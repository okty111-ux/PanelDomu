// Klimatyzatory Midea (Kaisai, Springer, Comfee…) – sterowanie lokalne protokołem Midea LAN (V2/V3, port 6444).
// Dla wersji V3 token i klucz pobierane są raz z chmury NetHome Plus, potem wszystko idzie w sieci domowej.
// Na podstawie biblioteki msmart-ng. Przygotował Okty.
#pragma once
#include <Arduino.h>
#include <ArduinoJson.h>
#include <LittleFS.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <mbedtls/md.h>
#include <mbedtls/aes.h>
#include <esp_random.h>
#include <vector>
#include <functional>
#include <algorithm>
#include "tlsclient.h"

namespace md {

typedef std::vector<uint8_t> B;

static String ip = "192.168.0.230";
static uint64_t devId = 0;
static int ver = 0;               // 2 lub 3 (z odpowiedzi na wykrywanie)
static String token, key;         // hex z chmury (V3)
static String acct, pass;         // opcjonalne własne konto NetHome Plus
static String mac = "102C8D374C50"; // MAC modułu Wi-Fi (z UniFi)
static bool wifiKeyFailed = false;
static uint32_t keyFailMs = 0;     // po nieudanym zdobyciu klucza nie próbujemy co chwilę
static String keyFailErr;
static String err;
static std::function<uint32_t()> activeMs;   // kiedy ktoś ostatnio korzystał z panelu
static SemaphoreHandle_t mtx = nullptr;

struct St {
    bool ok = false, power = false;
    int mode = 2, fan = 102, swing = 0, hum = 40;
    float target = 22, indoor = NAN, outdoor = NAN;
    bool eco = false, turbo = false, sleep = false, freeze = false, purifier = false;
    uint32_t at = 0;
};
static St st;

static const char* SIGN_KEY = "xhdiwjnchekd4d512chdjx5d8e4c394D2D7S";
static const char* APP_KEY = "3742e9e5842d4ad59c2db887e12449f9";   // NetHome Plus

// ---------------------------------------------------------------- pomocnicze
static String hexOf(const uint8_t* d, size_t n)
{
    static const char* h = "0123456789abcdef";
    String s;
    for (size_t i = 0; i < n; i++) { s += h[d[i] >> 4]; s += h[d[i] & 15]; }
    return s;
}
static B fromHex(const String& s)
{
    B o;
    for (size_t i = 0; i + 1 < s.length(); i += 2) o.push_back((uint8_t)strtoul(s.substring(i, i + 2).c_str(), nullptr, 16));
    return o;
}
static void hashOf(mbedtls_md_type_t t, const uint8_t* d, size_t n, uint8_t* o) { mbedtls_md(mbedtls_md_info_from_type(t), d, n, o); }
static String sha256hex(const String& s)
{
    uint8_t o[32];
    hashOf(MBEDTLS_MD_SHA256, (const uint8_t*)s.c_str(), s.length(), o);
    return hexOf(o, 32);
}
static void encKey(uint8_t k[16]) { hashOf(MBEDTLS_MD_MD5, (const uint8_t*)SIGN_KEY, strlen(SIGN_KEY), k); }

static B ecbEnc(const B& in)
{
    B d = in;
    uint8_t p = 16 - (d.size() % 16);
    d.insert(d.end(), p, p);
    uint8_t k[16];
    encKey(k);
    mbedtls_aes_context a;
    mbedtls_aes_init(&a);
    mbedtls_aes_setkey_enc(&a, k, 128);
    for (size_t i = 0; i < d.size(); i += 16) mbedtls_aes_crypt_ecb(&a, MBEDTLS_AES_ENCRYPT, &d[i], &d[i]);
    mbedtls_aes_free(&a);
    return d;
}
static bool ecbDec(const uint8_t* src, size_t n, B& out)
{
    if (!n || n % 16) return false;
    out.assign(src, src + n);
    uint8_t k[16];
    encKey(k);
    mbedtls_aes_context a;
    mbedtls_aes_init(&a);
    mbedtls_aes_setkey_dec(&a, k, 128);
    for (size_t i = 0; i < n; i += 16) mbedtls_aes_crypt_ecb(&a, MBEDTLS_AES_DECRYPT, &out[i], &out[i]);
    mbedtls_aes_free(&a);
    uint8_t p = out.back();
    if (p < 1 || p > 16) return false;
    out.resize(n - p);
    return true;
}
static void cbc(bool enc, const uint8_t* k32, uint8_t* d, size_t n)
{
    uint8_t iv[16] = {0};
    mbedtls_aes_context a;
    mbedtls_aes_init(&a);
    if (enc) mbedtls_aes_setkey_enc(&a, k32, 256);
    else mbedtls_aes_setkey_dec(&a, k32, 256);
    mbedtls_aes_crypt_cbc(&a, enc ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT, n, iv, d, d);
    mbedtls_aes_free(&a);
}
static uint8_t crc8(const uint8_t* d, size_t n)
{
    uint8_t c = 0;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int b = 0; b < 8; b++) c = (c & 1) ? (c >> 1) ^ 0x8C : c >> 1;
    }
    return c;
}

static void save()
{
    JsonDocument d;
    d["ip"] = ip;
    d["id"] = String((unsigned long long)devId);
    d["ver"] = ver;
    d["token"] = token;
    d["key"] = key;
    d["acct"] = acct;
    d["pass"] = pass;
    d["mac"] = mac;
    File f = LittleFS.open("/midea.json", "w");
    serializeJson(d, f);
    f.close();
}
static void loadCfg()
{
    File f = LittleFS.open("/midea.json", "r");
    if (!f) return;
    JsonDocument d;
    if (!deserializeJson(d, f)) {
        ip = d["ip"] | ip.c_str();
        devId = strtoull(d["id"] | "0", nullptr, 10);
        ver = d["ver"] | 0;
        token = (const char*)(d["token"] | "");
        key = (const char*)(d["key"] | "");
        acct = (const char*)(d["acct"] | "");
        pass = (const char*)(d["pass"] | "");
        mac = d["mac"] | mac.c_str();
    }
    f.close();
}

// ---------------------------------------------------------------- ramki i pakiety
static uint8_t msgId = 0;
static B frame(uint8_t type, B pl)
{
    pl.push_back(++msgId);
    pl.push_back(crc8(pl.data(), pl.size()));
    B f(10, 0);
    f[0] = 0xAA;
    f[1] = 10 + pl.size();
    f[2] = 0xAC;
    f[9] = type;
    f.insert(f.end(), pl.begin(), pl.end());
    uint8_t s = 0;
    for (size_t i = 1; i < f.size(); i++) s += f[i];
    f.push_back((uint8_t)(~s + 1));
    return f;
}
static B packet(const B& fr)
{
    B enc = ecbEnc(fr);
    size_t len = 40 + enc.size() + 16;
    B p = {0x5a, 0x5a, 0x01, 0x11, (uint8_t)len, (uint8_t)(len >> 8), 0x20, 0x00, 0, 0, 0, 0};
    time_t t = time(nullptr);
    struct tm tm;
    gmtime_r(&t, &tm);
    int y = tm.tm_year + 1900;
    uint8_t ts[8] = {0, (uint8_t)tm.tm_sec, (uint8_t)tm.tm_min, (uint8_t)tm.tm_hour, (uint8_t)tm.tm_mday, (uint8_t)(tm.tm_mon + 1), (uint8_t)(y % 100), (uint8_t)(y / 100)};
    p.insert(p.end(), ts, ts + 8);
    for (int i = 0; i < 8; i++) p.push_back((uint8_t)(devId >> (8 * i)));
    p.insert(p.end(), 12, 0);
    p.insert(p.end(), enc.begin(), enc.end());
    B s = p;
    s.insert(s.end(), SIGN_KEY, SIGN_KEY + strlen(SIGN_KEY));
    uint8_t h[16];
    hashOf(MBEDTLS_MD_MD5, s.data(), s.size(), h);
    p.insert(p.end(), h, h + 16);
    return p;
}
static bool unpacket(const uint8_t* d, size_t n, B& fr)
{
    if (n < 56 || d[0] != 0x5a || d[1] != 0x5a) return false;
    size_t len = d[4] | (d[5] << 8);
    if (len > n || len < 56) return false;
    return ecbDec(d + 40, len - 56, fr);
}

// ---------------------------------------------------------------- V3 (8370)
static uint16_t pktId = 0;
static uint8_t lkey[32];
static B v3hand(const B& tok)
{
    B h = {0x83, 0x70, (uint8_t)(tok.size() >> 8), (uint8_t)tok.size(), 0x20, 0x00, (uint8_t)(pktId >> 8), (uint8_t)pktId};
    pktId = (pktId + 1) & 0xFFF;
    h.insert(h.end(), tok.begin(), tok.end());
    return h;
}
static B v3enc(const B& data)
{
    size_t rem = (data.size() + 2) % 16, pad = rem ? 16 - rem : 0, len = data.size() + pad + 32;
    B h = {0x83, 0x70, (uint8_t)(len >> 8), (uint8_t)len, 0x20, (uint8_t)(pad << 4 | 0x6)};
    B pl = {(uint8_t)(pktId >> 8), (uint8_t)pktId};
    pktId = (pktId + 1) & 0xFFF;
    pl.insert(pl.end(), data.begin(), data.end());
    for (size_t i = 0; i < pad; i++) pl.push_back((uint8_t)esp_random());
    B hs = h;
    hs.insert(hs.end(), pl.begin(), pl.end());
    uint8_t hash[32];
    hashOf(MBEDTLS_MD_SHA256, hs.data(), hs.size(), hash);
    cbc(true, lkey, pl.data(), pl.size());
    B o = h;
    o.insert(o.end(), pl.begin(), pl.end());
    o.insert(o.end(), hash, hash + 32);
    return o;
}

static bool readN(WiFiClient& c, uint8_t* b, size_t n, uint32_t tmo)
{
    uint32_t t0 = millis();
    size_t got = 0;
    while (got < n) {
        if (!c.connected() && !c.available()) return false;
        int a = c.available();
        if (a > 0) {
            int r = c.read(b + got, std::min((size_t)a, n - got));
            if (r > 0) got += r;
        } else {
            if (millis() - t0 > tmo) return false;
            delay(5);
        }
    }
    return true;
}
// jeden pakiet V3; typ w `type`, zwraca ładunek (bez nagłówka i numeru pakietu)
static bool v3read(WiFiClient& c, uint8_t& type, B& out, uint32_t tmo)
{
    uint8_t h[6];
    if (!readN(c, h, 6, tmo)) return false;
    if (h[0] != 0x83 || h[1] != 0x70) { err = "zły nagłówek odpowiedzi"; return false; }
    size_t total = ((h[2] << 8) | h[3]) + 8;
    if (total < 8 || total > 2048) return false;
    B rest(total - 6);
    if (!readN(c, rest.data(), rest.size(), 2000)) return false;
    type = h[5] & 0xF;
    if (type == 0x1) {   // odpowiedź na uzgadnianie klucza
        if (rest.size() < 2) return false;
        out.assign(rest.begin() + 2, rest.end());
        return true;
    }
    if (type == 0x3 || type == 0x6) {
        if (rest.size() < 32 + 16) return false;
        size_t en = rest.size() - 32;
        B dec(rest.begin(), rest.begin() + en);
        cbc(false, lkey, dec.data(), dec.size());
        B hs(h, h + 6);
        hs.insert(hs.end(), dec.begin(), dec.end());
        uint8_t hash[32];
        hashOf(MBEDTLS_MD_SHA256, hs.data(), hs.size(), hash);
        if (memcmp(hash, &rest[en], 32) != 0) { err = "błąd podpisu odpowiedzi"; return false; }
        size_t pad = h[5] >> 4;
        if (dec.size() < 2 + pad) return false;
        out.assign(dec.begin() + 2, dec.end() - pad);
        return true;
    }
    if (type == 0xF) err = "klimatyzator zgłosił błąd (odrzucony klucz?)";
    return false;
}

// ---------------------------------------------------------------- stan
static float ptemp(uint8_t d, float dec)
{
    if (d == 0xFF) return NAN;
    float t = (d - 50) / 2.0f;
    if (dec > 0) return (float)(int)t + (t >= 0 ? dec : -dec);
    return t;
}
static bool parseState(const B& f)
{
    if (f.size() < 10 + 17 + 1 || f[0] != 0xAA || f[10] != 0xC0) return false;
    const uint8_t* p = &f[10];
    size_t n = f.size() - 11;
    St s = st;
    s.power = p[1] & 1;
    s.target = (p[2] & 0xF) + 16 + ((p[2] & 0x10) ? 0.5f : 0);
    s.mode = (p[2] >> 5) & 7;
    s.fan = p[3] & 0x7F;
    s.swing = p[7] & 0xF;
    s.turbo = (p[8] & 0x20) || (p[10] & 0x2);
    s.eco = p[9] & 0x10;
    s.purifier = p[9] & 0x20;
    s.sleep = p[10] & 0x1;
    s.indoor = ptemp(p[11], (p[15] & 0xF) / 10.0f);
    s.outdoor = ptemp(p[12], (p[15] >> 4) / 10.0f);
    int alt = p[13] & 0x1F;
    if (alt) s.target = alt + 12 + ((p[2] & 0x10) ? 0.5f : 0);
    if (n >= 20) s.hum = p[19] & 0x7F;
    if (n >= 22) s.freeze = p[21] & 0x80;
    s.ok = true;
    s.at = millis();
    st = s;
    return true;
}

// wysłanie ramki i odebranie stanu (każde zapytanie na nowym połączeniu)
static bool txrx(const B& fr)
{
    WiFiClient c;
    if (!c.connect(ip.c_str(), 6444, 3000)) { err = "brak połączenia z klimatyzatorem (" + ip + ")"; return false; }
    c.setNoDelay(true);
    B pk = packet(fr);
    if (ver == 3) {
        if (token.length() != 128 || key.length() != 64) { err = "brak klucza z chmury"; c.stop(); return false; }
        pktId = 0;
        B tok = fromHex(token), hs = v3hand(tok);
        c.write(hs.data(), hs.size());
        uint8_t ty = 0;
        B r;
        if (!v3read(c, ty, r, 3000) || ty != 0x1 || r.size() != 64) {
            if (err.isEmpty()) err = "klimatyzator nie potwierdził klucza";
            c.stop();
            return false;
        }
        B k = fromHex(key);
        uint8_t dec[32];
        memcpy(dec, r.data(), 32);
        cbc(false, k.data(), dec, 32);
        uint8_t hash[32];
        hashOf(MBEDTLS_MD_SHA256, dec, 32, hash);
        if (memcmp(hash, &r[32], 32) != 0) { err = "zły klucz – pobieram nowy"; token = ""; key = ""; c.stop(); return false; }
        for (int i = 0; i < 32; i++) lkey[i] = dec[i] ^ k[i];
        B e = v3enc(pk);
        c.write(e.data(), e.size());
    } else {
        c.write(pk.data(), pk.size());
    }
    uint32_t t0 = millis();
    bool got = false;
    while (!got && millis() - t0 < 4000) {
        B pl;
        if (ver == 3) {
            uint8_t ty = 0;
            if (!v3read(c, ty, pl, 4000 - (millis() - t0))) break;
        } else {
            uint8_t h[6];
            if (!readN(c, h, 6, 4000)) break;
            if (h[0] != 0x5a || h[1] != 0x5a) break;
            size_t len = h[4] | (h[5] << 8);
            if (len < 56 || len > 1024) break;
            pl.assign(h, h + 6);
            pl.resize(len);
            if (!readN(c, &pl[6], len - 6, 2000)) break;
        }
        B f;
        if (unpacket(pl.data(), pl.size(), f) && parseState(f)) got = true;
    }
    c.stop();
    if (!got && err.isEmpty()) err = "klimatyzator nie odpowiedział";
    return got;
}

// ---------------------------------------------------------------- wykrywanie i klucz z chmury
static const uint8_t DISC[] = {
    0x5a, 0x5a, 0x01, 0x11, 0x48, 0x00, 0x92, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0x75, 0xbd, 0x6b, 0x3e, 0x4f, 0x8b, 0x76,
    0x2e, 0x84, 0x9c, 0x6e, 0x57, 0x8d, 0x65, 0x90, 0x03, 0x6e, 0x9d, 0x43, 0x42, 0xa5, 0x0f, 0x1f,
    0x56, 0x9e, 0xb8, 0xec, 0x91, 0x8e, 0x92, 0xe5};

static bool discover()
{
    WiFiUDP u;
    if (!u.begin(6446)) { err = "UDP niedostępne"; return false; }
    IPAddress a;
    a.fromString(ip);
    for (int attempt = 0; attempt < 3; attempt++) {
        for (uint16_t port : {6445, 20086}) {
            u.beginPacket(a, port);
            u.write(DISC, sizeof(DISC));
            u.endPacket();
        }
        uint32_t t0 = millis();
        while (millis() - t0 < 1500) {
            int n = u.parsePacket();
            if (n > 0) {
                B b(n);
                u.read(b.data(), n);
                const uint8_t* d = b.data();
                size_t dn = n;
                int v = 0;
                if (dn >= 2 && d[0] == 0x83 && d[1] == 0x70) { v = 3; d += 8; dn = dn > 24 ? dn - 24 : 0; }
                else if (dn >= 2 && d[0] == 0x5a && d[1] == 0x5a) v = 2;
                if (v && dn >= 26) {
                    uint64_t id = 0;
                    for (int i = 0; i < 6; i++) id |= (uint64_t)d[20 + i] << (8 * i);
                    devId = id;
                    ver = v;
                    u.stop();
                    save();
                    return true;
                }
            }
            delay(20);
        }
    }
    u.stop();
    err = "klimatyzator nie odpowiada na wykrywanie (" + ip + ")";
    return false;
}

static String urlenc(const String& s)
{
    static const char* h = "0123456789ABCDEF";
    String o;
    for (size_t i = 0; i < s.length(); i++) {
        char c = s[i];
        if (isalnum((unsigned char)c) || c == '-' || c == '_' || c == '.' || c == '~') o += c;
        else if (c == ' ') o += '+';
        else { o += '%'; o += h[(uint8_t)c >> 4]; o += h[(uint8_t)c & 15]; }
    }
    return o;
}
typedef std::vector<std::pair<String, String>> KV;
static String cloudDev;
static String step;   // etap rozmowy z chmurą – do komunikatu błędu
static bool cloudReq(const char* path, KV kv, const String& session, JsonDocument& out)
{
    time_t t = time(nullptr);
    struct tm tm;
    gmtime_r(&t, &tm);
    char stamp[16];
    strftime(stamp, sizeof(stamp), "%Y%m%d%H%M%S", &tm);
    if (cloudDev.isEmpty()) { uint8_t r[8]; for (auto& x : r) x = esp_random(); cloudDev = hexOf(r, 8); }
    kv.push_back({"appId", "1017"});
    kv.push_back({"src", "1017"});
    kv.push_back({"format", "2"});
    kv.push_back({"clientType", "1"});
    kv.push_back({"language", "en_US"});
    kv.push_back({"deviceId", cloudDev});
    kv.push_back({"stamp", stamp});
    kv.push_back({"sessionId", session});
    std::sort(kv.begin(), kv.end(), [](const std::pair<String, String>& a, const std::pair<String, String>& b) { return a.first < b.first; });
    String q, body;
    for (auto& p : kv) {
        if (q.length()) { q += '&'; body += '&'; }
        q += p.first + "=" + p.second;
        body += p.first + "=" + urlenc(p.second);
    }
    body += "&sign=" + sha256hex(String(path) + q + APP_KEY);
    int code = -1;
    String resp;
    for (int tr = 0; tr < 3 && code <= 0; tr++) {   // pierwsze połączenie TLS czasem się nie udaje
        if (tr) delay(1500);
        if (tlsBeforeConnect) tlsBeforeConnect();
        WiFiClientSecure wc;
        wc.setInsecure();
        HTTPClient h;
        h.setTimeout(12000);
        if (!h.begin(wc, String("https://mapp.appsmb.com") + path)) continue;
        h.addHeader("Content-Type", "application/x-www-form-urlencoded");
        code = h.POST(body);
        resp = code > 0 ? h.getString() : "";
        h.end();
        wc.stop();
        if (tlsAfterClose) tlsAfterClose();
    }
    if (code != 200) { err = "chmura NetHome (" + step + "): HTTP " + String(code) + (code < 0 ? " – brak połączenia, wolna pamięć " + String(ESP.getFreeHeap() / 1024) + " kB" : ""); return false; }
    if (deserializeJson(out, resp)) { err = "chmura NetHome (" + step + "): zła odpowiedź"; return false; }
    int ec = out["errorCode"].is<const char*>() ? atoi(out["errorCode"] | "0") : (out["errorCode"] | 0);
    if (ec != 0) { err = "chmura NetHome (" + step + "): " + String((const char*)(out["msg"] | "błąd")) + " (" + String(ec) + ")"; return false; }
    return true;
}
static bool tokenWith(const String& a, const String& p)
{
    JsonDocument d;
    step = "login id";
    if (!cloudReq("/v1/user/login/id/get", {{"loginAccount", a}}, "", d)) return false;
    String lid = d["result"]["loginId"] | "";
    JsonDocument d2;
    String pw = sha256hex(lid + sha256hex(p) + APP_KEY);
    step = "logowanie";
    if (!cloudReq("/v1/user/login", {{"loginAccount", a}, {"password", pw}}, "", d2)) return false;
    String sid = d2["result"]["sessionId"] | "";
    for (int e = 0; e < 4; e++) {   // oba porządki bajtów ID, z numerem urządzenia i bez
        uint8_t idb[6];
        for (int i = 0; i < 6; i++) idb[(e & 1) == 0 ? i : 5 - i] = (uint8_t)(devId >> (8 * i));
        uint8_t hs[32];
        hashOf(MBEDTLS_MD_SHA256, idb, 6, hs);
        uint8_t ud[16];
        for (int i = 0; i < 16; i++) ud[i] = hs[i] ^ hs[16 + i];
        String udp = hexOf(ud, 16);
        JsonDocument t;
        step = "klucz " + String(e + 1);
        KV q = {{"udpid", udp}};
        if (e < 2) q.push_back({"applianceCodes", String((unsigned long long)devId)});
        if (!cloudReq("/v1/iot/secure/getToken", q, sid, t)) continue;
        for (JsonObject o : t["result"]["tokenlist"].as<JsonArray>()) {
            if (String((const char*)(o["udpId"] | "")).equalsIgnoreCase(udp)) {
                token = (const char*)(o["token"] | "");
                key = (const char*)(o["key"] | "");
                if (token.length() == 128 && key.length() == 64) { save(); err = ""; return true; }
            }
        }
    }
    if (err.isEmpty()) err = "chmura nie podała klucza dla tego klimatyzatora";
    return false;
}
static bool fetchToken()
{
    if (acct.length()) return tokenWith(acct, pass);
    // publiczne konta z biblioteki msmart-ng (klucz zależy od urządzenia, nie od konta)
    static const char* A[] = {"nethome+us@mailinator.com", "nethome+de@mailinator.com", "nethome+sea@mailinator.com"};
    String first;
    for (const char* a : A) {
        if (tokenWith(a, "password1")) return true;
        if (first.isEmpty()) first = err;
    }
    err = first + " | " + err;
    return false;
}

// klucz z danych Wi-Fi (moduły V3 bez klucza z chmury): R3 = SHA256(SSID + hasło + MAC),
// token = AES-256-CBC(R3, A) + SHA256(A), klucz = A (losowe 32 bajty)
static bool txrx(const B& fr);
static B queryFrame();
static bool tryWifiKey()
{
    String ssid = WiFi.SSID(), psk = WiFi.psk();
    B m = fromHex(mac);
    if (!ssid.length() || m.size() != 6) return false;
    for (int v = 0; v < 2; v++) {
        B in(ssid.begin(), ssid.end());
        in.insert(in.end(), psk.begin(), psk.end());
        if (v == 0) in.insert(in.end(), m.begin(), m.end());
        else in.insert(in.end(), m.rbegin(), m.rend());
        uint8_t r3[32], a[32], t[64];
        hashOf(MBEDTLS_MD_SHA256, in.data(), in.size(), r3);
        for (auto& x : a) x = esp_random();
        memcpy(t, a, 32);
        cbc(true, r3, t, 32);
        hashOf(MBEDTLS_MD_SHA256, a, 32, t + 32);
        token = hexOf(t, 64);
        key = hexOf(a, 32);
        err = "";
        if (txrx(queryFrame())) { save(); return true; }
    }
    token = "";
    key = "";
    return false;
}

static bool ensure()
{
    if (!devId || !ver) { if (!discover()) return false; }
    if (ver == 3 && (token.length() != 128 || key.length() != 64)) {
        if (keyFailMs && millis() - keyFailMs < 900000) { err = keyFailErr; return false; }
        if (!wifiKeyFailed) {
            if (tryWifiKey()) return true;
            wifiKeyFailed = true;
        }
        if (!fetchToken()) {
            err = "nie udało się uzyskać klucza – moduł odrzucił klucz z danych Wi-Fi, a chmura NetHome nie wydaje już kluczy (" + err + ")";
            keyFailMs = millis();
            if (!keyFailMs) keyFailMs = 1;
            keyFailErr = err;
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------- polecenia
static B queryFrame()
{
    return frame(0x03, {0x41, 0x81, 0x00, 0xFF, 0x03, 0xFF, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03});
}
static B setFrame(const St& s)
{
    int it = (int)s.target;
    bool half = s.target - it >= 0.25f;
    uint8_t temp = 0, alt = 0;
    if (it >= 17 && it <= 30) temp = (it - 16) & 0xF;
    else alt = (it - 12) & 0x1F;
    if (half) temp |= 0x10;
    return frame(0x02, {
        0x40,
        (uint8_t)(0x02 | 0x40 | (s.power ? 1 : 0)),
        (uint8_t)(temp | ((s.mode & 7) << 5)),
        (uint8_t)s.fan,
        0x7F, 0x7F, 0x00,
        (uint8_t)(0x30 | (s.swing & 0x3F)),
        (uint8_t)(s.turbo ? 0x20 : 0),
        (uint8_t)((s.eco ? 0x80 : 0) | (s.purifier ? 0x20 : 0)),
        (uint8_t)((s.sleep ? 1 : 0) | (s.turbo ? 2 : 0)),
        0, 0, 0, 0, 0, 0, 0,
        alt,
        (uint8_t)(s.hum & 0x7F),
        0,
        (uint8_t)(s.freeze ? 0x80 : 0),
        0,
        0});
}

static bool poll()
{
    if (!mtx) return false;
    xSemaphoreTake(mtx, portMAX_DELAY);
    err = "";
    bool ok = ensure() && txrx(queryFrame());
    if (!ok && token.isEmpty() && ver == 3 && devId) ok = ensure() && txrx(queryFrame());   // klucz wygasł – drugi raz z nowym
    if (!ok) st.ok = false;
    xSemaphoreGive(mtx);
    return ok;
}

// c: on/off/mode/temp/fan/swing/eco/turbo/ip/acct
static bool command(const String& c, JsonVariantConst v)
{
    if (c == "ip") { ip = String(v | ""); devId = 0; ver = 0; token = ""; key = ""; keyFailMs = 0; wifiKeyFailed = false; save(); return poll(); }
    if (c == "acct") { acct = String(v["a"] | ""); pass = String(v["p"] | ""); token = ""; key = ""; keyFailMs = 0; wifiKeyFailed = false; save(); return poll(); }
    if (c == "status") return poll();
    xSemaphoreTake(mtx, portMAX_DELAY);
    err = "";
    bool ok = ensure();
    if (ok && !st.ok) ok = txrx(queryFrame());
    if (ok) {
        St s = st;
        if (c == "on") s.power = true;
        else if (c == "off") s.power = false;
        else if (c == "mode") { s.mode = constrain((int)(v | 2), 1, 5); s.power = true; }
        else if (c == "temp") s.target = constrain((float)(v | 22.0f), 16.0f, 30.0f);
        else if (c == "fan") s.fan = (int)(v | 102);
        else if (c == "swing") s.swing = (int)(v | 0);
        else if (c == "eco") s.eco = (bool)(v | false);
        else if (c == "turbo") s.turbo = (bool)(v | false);
        else { err = "nieznane polecenie"; ok = false; }
        if (ok) {
            ok = txrx(setFrame(s));
            if (!ok && token.isEmpty() && ver == 3) ok = ensure() && txrx(setFrame(s));
        }
    }
    xSemaphoreGive(mtx);
    return ok;
}

static void task(void*)
{
    vTaskDelay(pdMS_TO_TICKS(20000));
    for (;;) {
        bool act = activeMs && millis() - activeMs() < 180000;
        if (act || millis() - st.at > 600000 || !st.at) poll();
        vTaskDelay(pdMS_TO_TICKS(act ? 15000 : 60000));
    }
}

static void begin()
{
    loadCfg();
    mtx = xSemaphoreCreateMutex();
    // bez osobnego zadania w tle (oszczędność pamięci) – stan odświeżany przy otwarciu okna na panelu
}

static void toJson(JsonObject o)
{
    o["ip"] = ip;
    o["ok"] = st.ok;
    if (devId) { o["id"] = String((unsigned long long)devId); o["ver"] = ver; }
    if (st.at) {
        o["on"] = st.power;
        o["mode"] = st.mode;
        o["target"] = st.target;
        o["fan"] = st.fan;
        o["swing"] = st.swing;
        o["eco"] = st.eco;
        o["turbo"] = st.turbo;
        if (!isnan(st.indoor)) o["in"] = st.indoor;
        if (!isnan(st.outdoor)) o["out"] = st.outdoor;
    }
    if (err.length()) o["err"] = err;
}

}  // namespace md
