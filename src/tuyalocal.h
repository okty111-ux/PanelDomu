// Sterowanie urządzeniami Tuya w sieci lokalnej (bez chmury) – protokoły 3.3, 3.4 i 3.5.
// Używane dla urządzeń, których chmura nie pozwala sterować (limit „controllable device pool”).
// Klucz lokalny i numery DP pobierane są z chmury (wystarcza uprawnienie „Read”),
// adres IP i wersję protokołu urządzenie samo ogłasza w sieci (UDP 6666/6667).
// Przygotował Okty.
#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <ArduinoJson.h>
#include <lwip/sockets.h>
#include <mbedtls/aes.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <esp_random.h>
#include <map>
#include <vector>

namespace tl {

struct Dev {
    String ip, ver;
    uint32_t seen = 0;      // ms ostatniego ogłoszenia w sieci
    bool found = false;     // adres znaleziony skanowaniem (urządzenie się nie ogłasza)
};
struct Info {
    String key;             // klucz lokalny (16 znaków)
    std::map<String, int> dp;  // kod -> numer DP
    uint32_t triedMs = 0;
};

static std::map<String, Dev> devs;    // gwId (= device id) -> adres
static std::map<String, Info> infos;  // device id -> klucz, DP
static SemaphoreHandle_t mtx;
static String lastErr;
static uint8_t udpKey[16];

typedef std::vector<uint8_t> Bytes;

static void put32(Bytes& b, uint32_t v)
{
    b.push_back(v >> 24); b.push_back(v >> 16); b.push_back(v >> 8); b.push_back(v);
}
static uint32_t get32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

static uint32_t crc32(const uint8_t* d, size_t n)
{
    uint32_t c = 0xFFFFFFFF;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320 & (0 - (c & 1)));
    }
    return ~c;
}

static Bytes pad(const uint8_t* d, size_t n)
{
    Bytes b(d, d + n);
    uint8_t p = 16 - (n % 16);
    for (int i = 0; i < p; i++) b.push_back(p);
    return b;
}
static void unpad(Bytes& b)
{
    if (b.empty()) return;
    uint8_t p = b.back();
    if (p >= 1 && p <= 16 && p <= b.size()) b.resize(b.size() - p);
}

static Bytes ecb(const uint8_t* key, const Bytes& in, bool enc)
{
    Bytes out(in.size());
    mbedtls_aes_context c;
    mbedtls_aes_init(&c);
    if (enc) mbedtls_aes_setkey_enc(&c, key, 128);
    else mbedtls_aes_setkey_dec(&c, key, 128);
    for (size_t i = 0; i + 16 <= in.size(); i += 16)
        mbedtls_aes_crypt_ecb(&c, enc ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT, &in[i], &out[i]);
    mbedtls_aes_free(&c);
    return out;
}

// GCM: zwraca szyfrogram, tag osobno
static bool gcmEnc(const uint8_t* key, const uint8_t* iv, const uint8_t* aad, size_t aadLen, const Bytes& pt, Bytes& ct, uint8_t tag[16])
{
    ct.resize(pt.size());
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 128);
    int r = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, pt.size(), iv, 12, aad, aadLen, pt.data(), ct.data(), 16, tag);
    mbedtls_gcm_free(&g);
    return r == 0;
}
static bool gcmDec(const uint8_t* key, const uint8_t* iv, const uint8_t* aad, size_t aadLen, const uint8_t* ct, size_t n, const uint8_t* tag, Bytes& pt)
{
    pt.resize(n);
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 128);
    int r = mbedtls_gcm_auth_decrypt(&g, n, iv, 12, aad, aadLen, tag, 16, ct, pt.data());
    mbedtls_gcm_free(&g);
    return r == 0;
}

static void hmac(const uint8_t* key, size_t kl, const uint8_t* d, size_t n, uint8_t out[32])
{
    mbedtls_md_context_t c;
    mbedtls_md_init(&c);
    mbedtls_md_setup(&c, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
    mbedtls_md_hmac_starts(&c, key, kl);
    mbedtls_md_hmac_update(&c, d, n);
    mbedtls_md_hmac_finish(&c, out);
    mbedtls_md_free(&c);
}

// ---------------------------------------------------------------- ramki
// 55AA (3.3 / 3.4)
static Bytes frame55(int v, uint32_t seq, uint32_t cmd, const Bytes& payload, const uint8_t* key)
{
    Bytes f;
    put32(f, 0x000055AA);
    put32(f, seq);
    put32(f, cmd);
    put32(f, payload.size() + (v == 34 ? 36 : 8));
    f.insert(f.end(), payload.begin(), payload.end());
    if (v == 34) {
        uint8_t h[32];
        hmac(key, 16, f.data(), f.size(), h);
        f.insert(f.end(), h, h + 32);
    } else {
        put32(f, crc32(f.data(), f.size()));
    }
    put32(f, 0x0000AA55);
    return f;
}
// 6699 (3.5)
static Bytes frame66(uint32_t seq, uint32_t cmd, const Bytes& pt, const uint8_t* key)
{
    Bytes f;
    put32(f, 0x00006699);
    f.push_back(0); f.push_back(0);
    put32(f, seq);
    put32(f, cmd);
    put32(f, 12 + pt.size() + 16);
    uint8_t iv[12];
    esp_fill_random(iv, 12);
    Bytes ct;
    uint8_t tag[16];
    gcmEnc(key, iv, &f[4], 14, pt, ct, tag);
    f.insert(f.end(), iv, iv + 12);
    f.insert(f.end(), ct.begin(), ct.end());
    f.insert(f.end(), tag, tag + 16);
    put32(f, 0x00009966);
    return f;
}

struct Msg {
    uint32_t cmd = 0;
    Bytes data;   // 3.3/3.4: surowy payload (bez CRC/HMAC); 3.5: odszyfrowany
    bool ok = false;
};

static bool readN(WiFiClient& c, uint8_t* b, size_t n, uint32_t tmo)
{
    uint32_t t0 = millis();
    size_t got = 0;
    while (got < n) {
        int a = c.available();
        if (a > 0) {
            int r = c.read(b + got, n - got);
            if (r > 0) got += r;
        } else {
            if (!c.connected() || millis() - t0 > tmo) return false;
            delay(5);
        }
    }
    return true;
}

static Msg readMsg(WiFiClient& c, int v, const uint8_t* key, uint32_t tmo = 4000)
{
    Msg m;
    uint8_t p[4];
    if (!readN(c, p, 4, tmo)) return m;
    uint32_t pre = get32(p);
    if (pre == 0x000055AA) {
        uint8_t h[12];
        if (!readN(c, h, 12, tmo)) return m;
        m.cmd = get32(h + 4);
        uint32_t len = get32(h + 8);
        if (len > 4096 || len < 8) return m;
        Bytes rest(len);
        if (!readN(c, rest.data(), len, tmo)) return m;
        size_t tr = (v == 34) ? 36 : 8;
        if (len < tr) return m;
        m.data.assign(rest.begin(), rest.end() - tr);
        m.ok = true;
    } else if (pre == 0x00006699) {
        uint8_t h[14];
        if (!readN(c, h, 14, tmo)) return m;
        m.cmd = get32(h + 6);
        uint32_t len = get32(h + 10);
        if (len > 4096 || len < 28) return m;
        Bytes rest(len + 4);
        if (!readN(c, rest.data(), len + 4, tmo)) return m;
        uint8_t aad[14];
        memcpy(aad, h, 14);
        if (!gcmDec(key, rest.data(), aad, 14, rest.data() + 12, len - 28, rest.data() + len - 16, m.data)) return m;
        m.ok = true;
    }
    return m;
}

// ---------------------------------------------------------------- polecenie lokalne
static bool sendDps(const String& id, const String& ip, const String& ver, const String& localKey, JsonObjectConst dps)
{
    int v = ver == "3.5" ? 35 : ver == "3.4" ? 34 : 33;
    uint8_t lk[16];
    memcpy(lk, localKey.c_str(), 16);
    WiFiClient c;
    c.setTimeout(4);
    if (!c.connect(ip.c_str(), 6668, 4000)) {
        lastErr = "brak połączenia z " + ip + ":6668";
        return false;
    }
    uint32_t seq = 1;
    uint8_t sk[16];
    memcpy(sk, lk, 16);
    if (v >= 34) {
        // uzgodnienie klucza sesji
        uint8_t ln[16];
        esp_fill_random(ln, 16);
        Bytes start;
        if (v == 34) {
            Bytes e = ecb(lk, pad(ln, 16), true);
            start = frame55(34, seq++, 3, e, lk);
        } else {
            start = frame66(seq++, 3, Bytes(ln, ln + 16), lk);
        }
        c.write(start.data(), start.size());
        Msg r = readMsg(c, v, lk);
        if (!r.ok) { lastErr = "brak odpowiedzi na uzgodnienie klucza (wersja " + ver + ")"; c.stop(); return false; }
        Bytes pl = r.data;
        if (v == 34) {
            if (pl.size() % 16 == 4) pl.erase(pl.begin(), pl.begin() + 4);  // kod odpowiedzi
            pl = ecb(lk, pl, false);
            unpad(pl);
        } else if (pl.size() == 52) {
            pl.erase(pl.begin(), pl.begin() + 4);
        }
        if (pl.size() < 16) { lastErr = "zły klucz lokalny?"; c.stop(); return false; }
        uint8_t rn[16];
        memcpy(rn, pl.data(), 16);
        uint8_t hm[32];
        hmac(lk, 16, rn, 16, hm);
        Bytes fin;
        if (v == 34) fin = frame55(34, seq++, 5, ecb(lk, pad(hm, 32), true), lk);
        else fin = frame66(seq++, 5, Bytes(hm, hm + 32), lk);
        c.write(fin.data(), fin.size());
        uint8_t x[16];
        for (int i = 0; i < 16; i++) x[i] = ln[i] ^ rn[i];
        if (v == 34) {
            Bytes s = ecb(lk, Bytes(x, x + 16), true);
            memcpy(sk, s.data(), 16);
        } else {
            Bytes ct;
            uint8_t tag[16];
            gcmEnc(lk, ln, nullptr, 0, Bytes(x, x + 16), ct, tag);
            memcpy(sk, ct.data(), 16);
        }
    }
    // treść polecenia
    JsonDocument j;
    uint32_t ts = (uint32_t)time(nullptr);
    String js;
    if (v == 33) {
        j["devId"] = id;
        j["uid"] = id;
        j["t"] = String(ts);
        j["dps"] = dps;
        serializeJson(j, js);
        Bytes e = ecb(lk, pad((const uint8_t*)js.c_str(), js.length()), true);
        Bytes p;
        const char* hv = "3.3";
        p.insert(p.end(), hv, hv + 3);
        p.insert(p.end(), 12, 0);
        p.insert(p.end(), e.begin(), e.end());
        Bytes f = frame55(33, seq++, 7, p, lk);
        c.write(f.data(), f.size());
    } else {
        j["protocol"] = 5;
        j["t"] = ts;
        j["data"]["dps"] = dps;
        serializeJson(j, js);
        Bytes p;
        const char* hv = v == 34 ? "3.4" : "3.5";
        p.insert(p.end(), hv, hv + 3);
        p.insert(p.end(), 12, 0);
        p.insert(p.end(), js.c_str(), js.c_str() + js.length());
        Bytes f = v == 34 ? frame55(34, seq++, 13, ecb(sk, pad(p.data(), p.size()), true), sk) : frame66(seq++, 13, p, sk);
        c.write(f.data(), f.size());
    }
    // odpowiedź (potwierdzenie albo nowy stan) – brak nie musi oznaczać błędu
    Msg r = readMsg(c, v, v >= 34 ? sk : lk, 2500);
    c.stop();
    if (!r.ok) {
        lastErr = "wysłano, brak potwierdzenia (wersja " + ver + ")";
        return true;
    }
    lastErr = "";
    return true;
}

// ---------------------------------------------------------------- nasłuch ogłoszeń UDP
static void handleUdp(const uint8_t* b, int n)
{
    if (n < 20) return;
    Bytes js;
    uint32_t pre = get32(b);
    if (pre == 0x000055AA) {
        uint32_t len = get32(b + 12);
        if (16 + len > (uint32_t)n || len < 12) return;
        const uint8_t* p = b + 16;
        size_t pl = len - 8;
        if (pl >= 4 && p[0] == 0 && p[1] == 0) { p += 4; pl -= 4; }  // kod odpowiedzi
        if (pl && p[0] == '{') js.assign(p, p + pl);
        else {
            js = ecb(udpKey, Bytes(p, p + (pl / 16) * 16), false);
            unpad(js);
        }
    } else if (pre == 0x00006699) {
        uint32_t len = get32(b + 14);
        if (18 + len > (uint32_t)n || len < 28) return;
        const uint8_t* d = b + 18;
        if (!gcmDec(udpKey, d, b + 4, 14, d + 12, len - 28, d + len - 16, js)) return;
        if (js.size() > 4 && js[0] == 0) js.erase(js.begin(), js.begin() + 4);
    } else return;
    while (!js.empty() && js.back() != '}') js.pop_back();
    size_t st = 0;
    while (st < js.size() && js[st] != '{') st++;
    if (st >= js.size()) return;
    JsonDocument d;
    if (deserializeJson(d, (const char*)&js[st], js.size() - st)) return;
    const char* id = d["gwId"] | "";
    const char* ip = d["ip"] | "";
    if (!*id || !*ip) return;
    xSemaphoreTake(mtx, portMAX_DELAY);
    Dev& dv = devs[id];
    dv.ip = ip;
    dv.ver = d["version"] | "3.3";
    dv.seen = millis();
    xSemaphoreGive(mtx);
}

static void udpTask(void*)
{
    int s[2] = {-1, -1};
    const int ports[2] = {6666, 6667};
    for (;;) {
        if (WiFi.status() != WL_CONNECTED) { vTaskDelay(pdMS_TO_TICKS(2000)); continue; }
        for (int i = 0; i < 2; i++) {
            if (s[i] >= 0) continue;
            s[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (s[i] < 0) continue;
            int one = 1;
            setsockopt(s[i], SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            sockaddr_in a = {};
            a.sin_family = AF_INET;
            a.sin_port = htons(ports[i]);
            a.sin_addr.s_addr = htonl(INADDR_ANY);
            if (bind(s[i], (sockaddr*)&a, sizeof(a)) < 0) { close(s[i]); s[i] = -1; }
        }
        fd_set fs;
        FD_ZERO(&fs);
        int mx = -1;
        for (int i = 0; i < 2; i++) if (s[i] >= 0) { FD_SET(s[i], &fs); if (s[i] > mx) mx = s[i]; }
        if (mx < 0) { vTaskDelay(pdMS_TO_TICKS(2000)); continue; }
        timeval tv = {2, 0};
        if (select(mx + 1, &fs, nullptr, nullptr, &tv) <= 0) continue;
        static uint8_t buf[1024];
        for (int i = 0; i < 2; i++) {
            if (s[i] < 0 || !FD_ISSET(s[i], &fs)) continue;
            int n = recv(s[i], buf, sizeof(buf), 0);
            if (n > 0) handleUdp(buf, n);
        }
    }
}

static void begin()
{
    mtx = xSemaphoreCreateMutex();
    const char* k = "yGAdlopoPVldABfn";
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_MD5), (const uint8_t*)k, 16, udpKey);
    xTaskCreate(udpTask, "tuyaudp", 6144, nullptr, 1, nullptr);
}

static bool seen(const String& id, uint32_t maxAgeMs = 90000)
{
    xSemaphoreTake(mtx, portMAX_DELAY);
    auto it = devs.find(id);
    bool r = it != devs.end() && (it->second.found || millis() - it->second.seen < maxAgeMs);
    xSemaphoreGive(mtx);
    return r;
}

// ---------------------------------------------------------------- szukanie urządzenia, które się nie ogłasza
// Próba uzgodnienia klucza (3.4/3.5) albo zapytania o stan (3.3) kluczem danego urządzenia –
// odpowiada poprawnie tylko właściwe urządzenie.
static String probe(const String& ip, const String& id, const uint8_t* lk)
{
    for (int v : {34, 35}) {
        WiFiClient c;
        if (!c.connect(ip.c_str(), 6668, 400)) return "";
        uint8_t ln[16];
        esp_fill_random(ln, 16);
        Bytes f = v == 34 ? frame55(34, 1, 3, ecb(lk, pad(ln, 16), true), lk) : frame66(1, 3, Bytes(ln, ln + 16), lk);
        c.write(f.data(), f.size());
        Msg r = readMsg(c, v, lk, 1500);
        c.stop();
        if (!r.ok) continue;
        Bytes pl = r.data;
        if (v == 34) {
            if (pl.size() % 16 == 4) pl.erase(pl.begin(), pl.begin() + 4);
            pl = ecb(lk, pl, false);
            unpad(pl);
        } else if (pl.size() == 52) pl.erase(pl.begin(), pl.begin() + 4);
        if (pl.size() < 48) continue;
        uint8_t h[32];
        hmac(lk, 16, ln, 16, h);
        if (memcmp(h, &pl[16], 32) == 0) return v == 34 ? "3.4" : "3.5";
    }
    WiFiClient c;
    if (!c.connect(ip.c_str(), 6668, 400)) return "";
    String js = "{\"gwId\":\"" + id + "\",\"devId\":\"" + id + "\",\"uid\":\"" + id + "\",\"t\":\"" + String((uint32_t)time(nullptr)) + "\"}";
    Bytes f = frame55(33, 1, 10, ecb(lk, pad((const uint8_t*)js.c_str(), js.length()), true), lk);
    c.write(f.data(), f.size());
    Msg r = readMsg(c, 33, lk, 1500);
    c.stop();
    if (!r.ok) return "";
    Bytes pl = r.data;
    if (pl.size() % 16 == 4) pl.erase(pl.begin(), pl.begin() + 4);
    if (pl.size() >= 15 && memcmp(pl.data(), "3.3", 3) == 0) pl.erase(pl.begin(), pl.begin() + 15);
    pl = ecb(lk, Bytes(pl.begin(), pl.begin() + (pl.size() / 16) * 16), false);
    unpad(pl);
    if (!pl.empty() && pl[0] == '{') return "3.3";
    return "";
}

static volatile bool scanning = false;
static String scanId, scanKey, scanMsg;

static void scanTask(void*)
{
    String id = scanId;
    uint8_t lk[16];
    memcpy(lk, scanKey.c_str(), 16);
    IPAddress me = WiFi.localIP(), mask = WiFi.subnetMask();
    std::vector<String> known;
    xSemaphoreTake(mtx, portMAX_DELAY);
    for (auto& p : devs) known.push_back(p.second.ip);
    xSemaphoreGive(mtx);
    String hit, ver;
    int last = mask[3] == 0 ? 254 : 254;
    for (int i = 1; i <= last && !hit.length(); i++) {
        IPAddress a(me[0], me[1], me[2], i);
        if (a == me) continue;
        String ip = a.toString();
        bool k = false;
        for (auto& q : known) if (q == ip) { k = true; break; }
        if (k) continue;
        scanMsg = "szukam bramy w sieci lokalnej… " + ip;
        WiFiClient c;
        if (!c.connect(ip.c_str(), 6668, 150)) continue;
        c.stop();
        ver = probe(ip, id, lk);
        if (ver.length()) hit = ip;
    }
    if (hit.length()) {
        xSemaphoreTake(mtx, portMAX_DELAY);
        Dev& d = devs[id];
        d.ip = hit;
        d.ver = ver;
        d.seen = millis();
        d.found = true;
        xSemaphoreGive(mtx);
        scanMsg = "znaleziono " + hit + " (wersja " + ver + ")";
    } else {
        scanMsg = "nie znaleziono urządzenia w sieci " + String(me[0]) + "." + String(me[1]) + "." + String(me[2]) + ".x";
    }
    scanning = false;
    vTaskDelete(nullptr);
}

static void startScan(const String& id, const String& key)
{
    if (scanning || key.length() != 16) return;
    scanning = true;
    scanId = id;
    scanKey = key;
    xTaskCreate(scanTask, "tuyascan", 8192, nullptr, 1, nullptr);
}

static void forget(const String& id)
{
    xSemaphoreTake(mtx, portMAX_DELAY);
    auto it = devs.find(id);
    if (it != devs.end() && it->second.found) devs.erase(it);
    xSemaphoreGive(mtx);
}

}  // namespace tl
