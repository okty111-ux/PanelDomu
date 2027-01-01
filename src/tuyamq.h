// Kolejka wiadomości Tuya (Pulsar przez WebSocket): chmura od razu wypycha zmiany stanu urządzeń,
// np. dzwonek i ruch przed wideodomofonem – bez odpytywania i bez zużywania limitu zapytań.
// Wymaga włączonej usługi „Message Service” w projekcie na platformie Tuya. Przygotował Okty.
#pragma once
#include <Arduino.h>
#include <ArduinoJson.h>
#include <mbedtls/md.h>
#include <mbedtls/aes.h>
#include <mbedtls/gcm.h>
#include <mbedtls/base64.h>
#include <esp_random.h>
#include <functional>
#include "tlsclient.h"

namespace mq {

static String accessId, secret;
static String host = "mqe.tuyaeu.com";
static std::function<void(const String& devId, JsonArrayConst status)> onStatus;
static volatile bool connected = false;
static String err = "nie uruchomiono";
static uint32_t msgs = 0, lastMsgMs = 0, upSinceMs = 0;
static String lastEv;   // skrót ostatniej wiadomości – do diagnostyki
static volatile uint32_t pauseUntil = 0;   // chwilowe wstrzymanie, gdy inne połączenie TLS potrzebuje pamięci
static bool paused() { return pauseUntil && (int32_t)(pauseUntil - millis()) > 0; }
// zwalnia pamięć zajętą przez stałe połączenie na `ms` milisekund
static void resumeSoon()
{
    if (paused()) pauseUntil = millis() + 300;
}
static void pauseFor(uint32_t ms)
{
    uint32_t u = millis() + ms;
    pauseUntil = u ? u : 1;
    uint32_t t0 = millis();
    while (connected && millis() - t0 < 1500) delay(20);
    delay(30);
}

static String md5hex(const String& s)
{
    uint8_t o[16];
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_MD5), (const uint8_t*)s.c_str(), s.length(), o);
    char h[33];
    for (int i = 0; i < 16; i++) sprintf(h + 2 * i, "%02x", o[i]);
    return String(h);
}
static bool b64dec(const char* in, size_t n, std::vector<uint8_t>& out)
{
    size_t ol = 0;
    mbedtls_base64_decode(nullptr, 0, &ol, (const uint8_t*)in, n);
    out.resize(ol + 1);
    if (mbedtls_base64_decode(out.data(), out.size(), &ol, (const uint8_t*)in, n)) return false;
    out.resize(ol);
    return true;
}
// treść zaszyfrowana kluczem = znaki 8..24 Access Secret: AES-ECB (starsze) albo AES-GCM (nowsze)
static bool decrypt(const char* b64, String& out)
{
    std::vector<uint8_t> c;
    if (!b64dec(b64, strlen(b64), c) || c.size() < 16) return false;
    String k = secret.substring(8, 24);
    if (c.size() % 16 == 0) {
        std::vector<uint8_t> p(c.size());
        mbedtls_aes_context a;
        mbedtls_aes_init(&a);
        mbedtls_aes_setkey_dec(&a, (const uint8_t*)k.c_str(), 128);
        for (size_t i = 0; i < c.size(); i += 16) mbedtls_aes_crypt_ecb(&a, MBEDTLS_AES_DECRYPT, &c[i], &p[i]);
        mbedtls_aes_free(&a);
        uint8_t pad = p.back();
        if (pad >= 1 && pad <= 16 && p[0] == '{') {
            out = String((const char*)p.data(), p.size() - pad);
            return true;
        }
    }
    if (c.size() > 28) {
        size_t n = c.size() - 28;
        std::vector<uint8_t> p(n + 1, 0);
        mbedtls_gcm_context g;
        mbedtls_gcm_init(&g);
        mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, (const uint8_t*)k.c_str(), 128);
        int r = mbedtls_gcm_auth_decrypt(&g, n, c.data(), 12, nullptr, 0, c.data() + 12 + n, 16, c.data() + 12, p.data());
        mbedtls_gcm_free(&g);
        if (r == 0) { out = String((const char*)p.data(), n); return true; }
    }
    return false;
}

// ---------------------------------------------------------------- WebSocket
static Tls* cli = nullptr;
static bool wsSend(uint8_t op, const uint8_t* d, size_t n)
{
    uint8_t h[14];
    size_t hl = 0;
    h[hl++] = 0x80 | op;
    if (n < 126) h[hl++] = 0x80 | n;
    else { h[hl++] = 0x80 | 126; h[hl++] = n >> 8; h[hl++] = n & 0xFF; }
    uint8_t m[4];
    uint32_t r = esp_random();
    memcpy(m, &r, 4);
    memcpy(h + hl, m, 4);
    hl += 4;
    std::vector<uint8_t> b(h, h + hl);
    for (size_t i = 0; i < n; i++) b.push_back(d[i] ^ m[i & 3]);
    return cli->write(b.data(), b.size());
}
static bool wsText(const String& s) { return wsSend(0x1, (const uint8_t*)s.c_str(), s.length()); }

static void handle(const uint8_t* d, size_t n)
{
    JsonDocument j;
    if (deserializeJson(j, (const char*)d, n)) return;
    String mid = j["messageId"] | "";
    const char* pl = j["payload"] | "";
    if (mid.length()) wsText("{\"messageId\":\"" + mid + "\"}");   // potwierdzenie – inaczej chmura powtarza
    std::vector<uint8_t> raw;
    if (!*pl || !b64dec(pl, strlen(pl), raw)) return;
    JsonDocument p;
    if (deserializeJson(p, (const char*)raw.data(), raw.size())) return;
    String plain;
    if (!decrypt(p["data"] | "", plain)) { err = "nie da się odszyfrować wiadomości (sprawdź Access Secret)"; return; }
    JsonDocument e;
    if (deserializeJson(e, plain)) return;
    msgs++;
    lastMsgMs = millis();
    // stary format (protocol 4): devId + status[]; nowy (bizCode devicePropertyMessage): bizData.devId + properties[]
    String dev = e["devId"] | "";
    JsonArrayConst st = e["status"].as<JsonArrayConst>();
    if (st.isNull() && e["bizData"].is<JsonObject>()) {
        JsonObjectConst bd = e["bizData"].as<JsonObjectConst>();
        if (!dev.length()) dev = bd["devId"] | "";
        st = bd["properties"].as<JsonArrayConst>();
        if (st.isNull()) st = bd["status"].as<JsonArrayConst>();
        if (st.isNull() && String((const char*)(e["bizCode"] | "")) == "deviceEventMessage") {
            // zdarzenie (np. dzwonek): przekazujemy jako kod "event:<nazwa>"
            JsonDocument ev;
            JsonObject it = ev.add<JsonObject>();
            String code = bd["eventCode"] | (bd["code"] | "");
            it["code"] = "event:" + code;
            it["value"] = true;
            if (dev.length() && onStatus) onStatus(dev, ev.as<JsonArrayConst>());
            return;
        }
    }
    lastEv = dev.substring(0, 6) + ": " + plain.substring(0, 120);
    if (dev.length() && !st.isNull() && onStatus) onStatus(dev, st);
}

static bool session()
{
    if (!cli) { cli = new Tls(); cli->noHook = true; }
    if (!cli->connect(host, 8285)) { err = "połączenie: " + cli->err; return false; }
    uint8_t kb[16];
    for (auto& x : kb) x = esp_random();
    uint8_t k64[32];
    size_t kl = 0;
    mbedtls_base64_encode(k64, sizeof(k64), &kl, kb, 16);
    String pwd = md5hex(accessId + md5hex(secret)).substring(8, 24);
    String path = "/ws/v2/consumer/persistent/" + accessId + "/out/event/" + accessId + "-sub?ackTimeoutMillis=3000&subscriptionType=Failover";
    String rq = "GET " + path + " HTTP/1.1\r\nHost: " + host + ":8285\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " +
                String((const char*)k64).substring(0, kl) + "\r\nSec-WebSocket-Version: 13\r\nusername: " + accessId + "\r\npassword: " + pwd + "\r\n\r\n";
    if (!cli->write((const uint8_t*)rq.c_str(), rq.length())) { err = "wysyłanie nagłówka"; return false; }
    String hdr;
    uint32_t t0 = millis();
    while (hdr.indexOf("\r\n\r\n") < 0 && millis() - t0 < 10000) {
        uint8_t c;
        if (cli->read(&c, 1, 10000)) hdr += (char)c;
        else break;
        if (hdr.length() > 2000) break;
    }
    if (hdr.indexOf(" 101") < 0) {
        int e = hdr.indexOf("\r\n");
        err = "odmowa: " + (e > 0 ? hdr.substring(0, e) : String("brak odpowiedzi"));
        if (hdr.indexOf(" 401") > 0 || hdr.indexOf(" 403") > 0 || hdr.indexOf(" 404") > 0 || hdr.indexOf(" 500") > 0)
            err += " – włącz „Message Service” w projekcie Tuya";
        return false;
    }
    connected = true;
    upSinceMs = millis();
    err = "";
    uint32_t lastPing = millis();
    std::vector<uint8_t> msg;
    for (;;) {
        if (paused()) { err = "wstrzymane na chwilę (inne połączenie)"; break; }
        if (millis() - lastPing > 25000) {
            if (!wsSend(0x9, nullptr, 0)) break;
            lastPing = millis();
        }
        uint8_t h[2];
        int r = cli->readSome(h, 1, 1000);
        if (r == 0) continue;
        if (r < 0) break;
        if (!cli->read(h + 1, 1, 5000)) break;
        uint8_t op = h[0] & 0x0F;
        bool fin = h[0] & 0x80;
        uint64_t len = h[1] & 0x7F;
        if (len == 126) { uint8_t e[2]; if (!cli->read(e, 2, 5000)) break; len = (e[0] << 8) | e[1]; }
        else if (len == 127) { uint8_t e[8]; if (!cli->read(e, 8, 5000)) break; len = 0; for (int i = 0; i < 8; i++) len = (len << 8) | e[i]; }
        if (len > 32768) { err = "za duża wiadomość"; break; }
        std::vector<uint8_t> b(len);
        if (len && !cli->read(b.data(), len, 10000)) break;
        if (op == 0x8) { err = "chmura zamknęła połączenie"; break; }
        if (op == 0x9) { wsSend(0xA, b.data(), b.size()); continue; }
        if (op == 0xA) continue;
        if (op == 0x1 || op == 0x2) msg = b;
        else if (op == 0x0) msg.insert(msg.end(), b.begin(), b.end());
        if (fin && msg.size()) { handle(msg.data(), msg.size()); msg.clear(); }
    }
    connected = false;
    if (err.isEmpty()) err = "rozłączono";
    cli->stop();
    return true;
}

static void task(void*)
{
    vTaskDelay(pdMS_TO_TICKS(15000));
    uint32_t backoff = 10000;
    for (;;) {
        while (paused()) vTaskDelay(pdMS_TO_TICKS(500));
        if (accessId.length() && secret.length() >= 24 && WiFi.status() == WL_CONNECTED) {
            if (ESP.getFreeHeap() < 60000) err = "za mało pamięci na połączenie (" + String(ESP.getFreeHeap() / 1024) + " kB)";
            else {
                uint32_t t0 = millis();
                session();
                if (paused()) backoff = 200;   // wstrzymane – wracamy zaraz po zwolnieniu
                else if (millis() - t0 > 120000) backoff = 2000;   // długo działało – szybko wracamy
                else backoff = min<uint32_t>(backoff * 2, 600000);
            }
        }
        vTaskDelay(pdMS_TO_TICKS(backoff));
    }
}

static void begin(const String& id, const String& sec, const String& apiHost)
{
    accessId = id;
    secret = sec;
    if (apiHost.indexOf("tuyaus") >= 0) host = "mqe.tuyaus.com";
    else if (apiHost.indexOf("tuyacn") >= 0) host = "mqe.tuyacn.com";
    else if (apiHost.indexOf("tuyain") >= 0) host = "mqe.tuyain.com";
    xTaskCreate(task, "tuyamq", 8192, nullptr, 1, nullptr);
}

}  // namespace mq
