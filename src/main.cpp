// PanelDomu – panel domu na ESP32: rzut parteru i piętra, sterowanie urządzeniami Tuya przez Tuya Cloud.
// Przygotował Okty.
#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <ESPmDNS.h>
#include <LittleFS.h>
#include <ArduinoJson.h>
#include <Update.h>
#include <HTTPClient.h>
#include <esp_http_client.h>
#include <mbedtls/md.h>
#include <mbedtls/base64.h>
#include <sys/time.h>
#include <time.h>
#include <map>
#include <vector>
#include <set>
#include "tuyalocal.h"
#include "androidtv.h"
#include "tuyartc.h"
#include "philips.h"
#include "midea.h"
#include "tuyamq.h"

extern "C" esp_err_t esp_crt_bundle_attach(void* conf);

#ifndef FW_VERSION
#define FW_VERSION 0
#endif
#ifndef FW_REPO
#define FW_REPO "okty111-ux/PanelDomu"
#endif
#ifndef FW_ASSET
#define FW_ASSET "paneldomu-esp32c3.bin"
#endif

extern const uint8_t INDEX_GZ[] asm("_binary_web_index_html_gz_start");
extern const uint8_t INDEX_GZ_END[] asm("_binary_web_index_html_gz_end");
extern const char SETUP_HTML[] asm("_binary_web_setup_html_start");
// hls.js 0.14.17 (light, gzip) – odtwarzacz podglądu domofonu podawany z płytki (stary tablet nie łączy się z CDN)
extern const uint8_t HLS_GZ[] asm("_binary_web_hls_js_gz_start");
extern const uint8_t HLS_GZ_END[] asm("_binary_web_hls_js_gz_end");

static WebServer server(80);
static SemaphoreHandle_t dataMtx;  // stan urządzeń, konfiguracja
static SemaphoreHandle_t tuyaMtx;  // jedno zapytanie do chmury naraz

struct Lock {
    SemaphoreHandle_t m;
    explicit Lock(SemaphoreHandle_t x) : m(x) { xSemaphoreTake(m, portMAX_DELAY); }
    ~Lock() { xSemaphoreGive(m); }
};

// ------------------------------------------------------------------ urządzenia na rzucie
struct PDev {
    const char* id;
    const char* kind;
    const char* defTid;
};
static const PDev PDEVS[] = {
    {"brama", "gate", "bf3d65b7b6cd3884a35wim"},
    {"domofon", "intercom", "bfe9564849530a86bajkpx"},
    {"drzwi", "door", "bfdacabc254a6c9a772nv0"},
    {"r_kuch", "cover", "bf3735c9b88c109bd0i9lw"},
    {"r_sal_s", "cover", "bf7677da4196fbaccdnjlh"},
    {"r_sal_p", "cover", "bf889128d36fcfc744yaff"},
    {"th_sal", "th", "bfece831e57cab83bdbucn"},
    {"th_gar", "th", "bfd800ybozm2bnpa"},
    {"th_syp", "th", "bf41caee6c5435820c06sf"},
    {"t_biuro", "th", "bf3bb5wupnnf5v9d"},
    {"podl", "valve", "bfb016612cc0bc50de6epj"},
    {"sw_sch", "light", "bf89b60a52b266ee82hv4y"},
    {"wen_gar", "fan", "bfd2d48bc31698467esu72"},
    {"ob_gar", "presence", "bf9a90a31ace145e83fyuf"},
    {"sw_gar", "light", "bf50601606cb8732e6t72z"},  // moduł „garaż”: kanał 1 światło, kanał 2 brama
    {"led_gar", "led", "bfc3347bef3176bb1eylcv"},
    {"wen_syp", "fan", "bfb97663ac15a3f0b2st2j"},
    {"ru_gard", "motion", "bff95ae92af071e888ug15"},
    {"sw_gard", "light", "bf38d32ba18c71e37eoyx4"},
    {"przycisk", "button", "bf601b67b0dbb6ce95fvgd"},  // „przycisk garaż” (inching) – otwieranie bramy
    {"odkurzacz", "vacuum", "bfa1ecmjecorftiy"},       // Dreame przez Matter w Tuya (na razie tylko odczyt)
};
static const int NDEV = sizeof(PDEVS) / sizeof(PDEVS[0]);

// ------------------------------------------------------------------ konfiguracja
struct Cfg {
    String ssid, pass;
    String cid, secret;
    String host = "openapi.tuyaeu.com";
    int pollDay = 150;    // s
    int pollNight = 600;  // s (23:00–6:00)
    int gateCmd = 0;      // 0: brama Garaż, 1: moduł garaż kanał 2, 2: przycisk garaż
    bool coverInv = false;
    bool gateInv = false;
    String fusion = "192.168.0.222";  // Fusion (OpenDTU) – produkcja PV i sieć
    String tid[NDEV];
} cfg;

static void loadCfg()
{
    for (int i = 0; i < NDEV; i++) cfg.tid[i] = PDEVS[i].defTid;
    File f = LittleFS.open("/config.json", "r");
    if (!f) return;
    JsonDocument d;
    if (deserializeJson(d, f)) {
        f.close();
        return;
    }
    f.close();
    cfg.ssid = d["ssid"] | "";
    cfg.pass = d["pass"] | "";
    cfg.cid = d["cid"] | "";
    cfg.secret = d["secret"] | "";
    cfg.host = d["host"] | "openapi.tuyaeu.com";
    cfg.pollDay = constrain((int)(d["poll_day"] | 150), 30, 3600);
    cfg.pollNight = constrain((int)(d["poll_night"] | 600), 30, 7200);
    cfg.gateCmd = constrain((int)(d["gate_cmd"] | 0), 0, 2);
    cfg.coverInv = d["cover_inv"] | false;
    cfg.gateInv = d["gate_inv"] | false;
    cfg.fusion = d["fusion"] | "192.168.0.222";
    for (int i = 0; i < NDEV; i++) {
        const char* t = d["tid"][PDEVS[i].id] | (const char*)nullptr;
        if (t) cfg.tid[i] = t;
    }
}

static void saveCfg()
{
    JsonDocument d;
    d["ssid"] = cfg.ssid;
    d["pass"] = cfg.pass;
    d["cid"] = cfg.cid;
    d["secret"] = cfg.secret;
    d["host"] = cfg.host;
    d["poll_day"] = cfg.pollDay;
    d["poll_night"] = cfg.pollNight;
    d["gate_cmd"] = cfg.gateCmd;
    d["cover_inv"] = cfg.coverInv;
    d["gate_inv"] = cfg.gateInv;
    d["fusion"] = cfg.fusion;
    for (int i = 0; i < NDEV; i++) d["tid"][PDEVS[i].id] = cfg.tid[i];
    File f = LittleFS.open("/config.json", "w");
    if (!f) return;
    serializeJson(d, f);
    f.close();
}

static int devIndex(const String& id)
{
    for (int i = 0; i < NDEV; i++)
        if (id == PDEVS[i].id) return i;
    return -1;
}

// ------------------------------------------------------------------ stan
static JsonDocument raw;                // tid -> {code: value}
// energia z Fusion
static JsonDocument energy;
static uint32_t lastFusionMs = 0;
static bool fusionOk = false;
static String fusionErr;
static std::map<String, bool> online;   // tid -> online
static String lastErr;
static uint32_t lastPollMs = 0, nextPollMs = 0, lastOnlineMs = 0;
static bool everPolled = false, pollOk = false;
static volatile uint32_t lastClientMs = 0;
static String liveInfo;
static volatile uint32_t lastActiveMs = 0;   // ostatni dotyk panelu (ktoś z niego korzysta)   // diagnostyka startu podglądu domofonu   // ostatnie zapytanie panelu o stan (ekran otwarty)
static uint32_t valveOffAt = 0;          // ms, 0 = brak
static uint32_t gateMovingUntil = 0;
static int gateOpenBefore = -1;

// licznik zapytań w miesiącu (limit darmowego planu Tuya: 26 000 / miesiąc)
static String usageMonth;
static uint32_t usageCount = 0, usageSaved = 0;

static bool timeValid()
{
    return time(nullptr) > 1700000000;
}

static String monthKey()
{
    time_t t = time(nullptr);
    struct tm tm;
    localtime_r(&t, &tm);
    char b[8];
    strftime(b, sizeof b, "%Y-%m", &tm);
    return b;
}

static void loadUsage()
{
    File f = LittleFS.open("/usage.json", "r");
    if (!f) return;
    JsonDocument d;
    if (!deserializeJson(d, f)) {
        usageMonth = d["m"] | "";
        usageCount = d["n"] | 0;
        usageSaved = usageCount;
    }
    f.close();
}

static void saveUsage()
{
    File f = LittleFS.open("/usage.json", "w");
    if (!f) return;
    JsonDocument d;
    d["m"] = usageMonth;
    d["n"] = usageCount;
    serializeJson(d, f);
    f.close();
    usageSaved = usageCount;
}

static void countCall()
{
    if (timeValid()) {
        String m = monthKey();
        if (m != usageMonth) {
            usageMonth = m;
            usageCount = 0;
        }
    }
    usageCount++;
    if (usageCount - usageSaved >= 10) saveUsage();
}

// ------------------------------------------------------------------ HTTPS
static bool httpsReq(const char* method, const String& url, const String& body,
    const std::vector<std::pair<String, String>>& hdr, String& resp, int& status, int maxLen = 24000)
{
    if (tlsBeforeConnect) tlsBeforeConnect();
    esp_http_client_config_t c = {};
    c.url = url.c_str();
    c.crt_bundle_attach = esp_crt_bundle_attach;
    c.timeout_ms = 12000;
    c.buffer_size = 2048;
    c.buffer_size_tx = 1536;
    c.disable_auto_redirect = true;
    c.method = strcmp(method, "POST") == 0 ? HTTP_METHOD_POST : HTTP_METHOD_GET;
    esp_http_client_handle_t h = esp_http_client_init(&c);
    if (!h) return false;
    for (auto& p : hdr) esp_http_client_set_header(h, p.first.c_str(), p.second.c_str());
    bool ok = false;
    if (esp_http_client_open(h, body.length()) == ESP_OK) {
        if (body.length()) esp_http_client_write(h, body.c_str(), body.length());
        esp_http_client_fetch_headers(h);
        status = esp_http_client_get_status_code(h);
        resp = "";
        char buf[512];
        int n;
        while ((n = esp_http_client_read(h, buf, sizeof buf)) > 0) {
            if ((int)resp.length() + n > maxLen) break;
            resp.concat(buf, n);
        }
        ok = true;
    } else {
        status = -1;
    }
    esp_http_client_close(h);
    esp_http_client_cleanup(h);
    mq::resumeSoon();
    return ok;
}

// ------------------------------------------------------------------ Tuya OpenAPI (podpis HMAC-SHA256)
static String token;
static uint32_t tokenUntil = 0;

static String hexs(const uint8_t* d, size_t n, bool upper)
{
    static const char* lo = "0123456789abcdef";
    static const char* up = "0123456789ABCDEF";
    const char* a = upper ? up : lo;
    String s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; i++) {
        s += a[d[i] >> 4];
        s += a[d[i] & 15];
    }
    return s;
}

static String sha256hex(const String& s)
{
    uint8_t o[32];
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), (const uint8_t*)s.c_str(), s.length(), o);
    return hexs(o, 32, false);
}

static String hmacUpper(const String& key, const String& msg)
{
    uint8_t o[32];
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), (const uint8_t*)key.c_str(), key.length(),
        (const uint8_t*)msg.c_str(), msg.length(), o);
    return hexs(o, 32, true);
}

static String nowMsStr()
{
    struct timeval tv;
    gettimeofday(&tv, nullptr);
    uint64_t ms = (uint64_t)tv.tv_sec * 1000ULL + tv.tv_usec / 1000;
    char b[24];
    snprintf(b, sizeof b, "%llu", (unsigned long long)ms);
    return b;
}

static bool tuyaRaw(const char* method, const String& path, const String& body, JsonDocument& out, bool withToken)
{
    String t = nowMsStr();
    String sts = String(method) + "\n" + sha256hex(body) + "\n\n" + path;
    String sign = hmacUpper(cfg.secret, cfg.cid + (withToken ? token : String()) + t + sts);
    std::vector<std::pair<String, String>> h = {
        {"client_id", cfg.cid}, {"sign", sign}, {"t", t}, {"sign_method", "HMAC-SHA256"}, {"nonce", ""},
        {"Content-Type", "application/json"}};
    if (withToken) h.push_back({"access_token", token});
    String resp;
    int st = 0;
    countCall();
    if (!httpsReq(method, "https://" + cfg.host + path, body, h, resp, st)) {
        lastErr = "Brak połączenia z chmurą Tuya";
        return false;
    }
    out.clear();
    if (deserializeJson(out, resp)) {
        lastErr = "Chmura Tuya: odpowiedź HTTP " + String(st);
        return false;
    }
    if (!(out["success"] | false)) {
        int code = out["code"] | 0;
        lastErr = "Tuya " + String(code) + ": " + String((const char*)(out["msg"] | ""));
        if (code == 1010 || code == 1011 || code == 1012) token = "";  // token nieważny
        return false;
    }
    return true;
}

static bool ensureToken()
{
    if (cfg.cid.isEmpty() || cfg.secret.isEmpty()) {
        lastErr = "Wpisz Access ID i Access Secret w ustawieniach";
        return false;
    }
    if (!timeValid()) {
        lastErr = "Czekam na czas z internetu (NTP)";
        return false;
    }
    if (token.length() && (int32_t)(tokenUntil - millis()) > 0) return true;
    JsonDocument d;
    if (!tuyaRaw("GET", "/v1.0/token?grant_type=1", "", d, false)) return false;
    token = d["result"]["access_token"] | "";
    uint32_t exp = d["result"]["expire_time"] | 7200;
    tokenUntil = millis() + (exp > 120 ? exp - 60 : exp) * 1000UL;
    return token.length() > 0;
}

static bool tuya(const char* method, const String& path, const String& body, JsonDocument& out)
{
    Lock l(tuyaMtx);
    if (!ensureToken()) return false;
    if (tuyaRaw(method, path, body, out, true)) return true;
    if (token.isEmpty() && ensureToken()) return tuyaRaw(method, path, body, out, true);  // ponów z nowym tokenem
    return false;
}

static String uniqueIds()
{
    String ids;
    for (int i = 0; i < NDEV; i++) {
        const String& t = cfg.tid[i];
        if (t.isEmpty() || ids.indexOf(t) >= 0) continue;
        if (ids.length()) ids += ",";
        ids += t;
    }
    return ids;
}

// chmura przyjmuje najwyżej 20 urządzeń w jednym zapytaniu – lista dzielona na paczki
static std::vector<String> idChunks()
{
    std::vector<String> out;
    String ids = uniqueIds(), cur;
    int n = 0, start = 0;
    while (start < (int)ids.length()) {
        int c = ids.indexOf(',', start);
        if (c < 0) c = ids.length();
        String id = ids.substring(start, c);
        start = c + 1;
        if (n == 20) { out.push_back(cur); cur = ""; n = 0; }
        if (cur.length()) cur += ",";
        cur += id;
        n++;
    }
    if (cur.length()) out.push_back(cur);
    return out;
}

static void pollStatus()
{
    std::vector<String> chunks = idChunks();
    if (chunks.empty()) return;
    bool okAll = true;
    for (auto& ids : chunks) {
        JsonDocument d;
        bool ok = tuya("GET", "/v1.0/iot-03/devices/status?device_ids=" + ids, "", d);
        if (!ok) { okAll = false; continue; }
        Lock l(dataMtx);
        for (JsonObject dev : d["result"].as<JsonArray>()) {
            const char* id = dev["id"] | "";
            if (!*id) continue;
            JsonObject o = raw[id].to<JsonObject>();
            for (JsonObject s : dev["status"].as<JsonArray>()) {
                const char* code = s["code"] | "";
                if (*code) o[code] = s["value"];
            }
        }
    }
    lastPollMs = millis();
    pollOk = okAll;
    if (!okAll) return;
    everPolled = true;
    lastErr = "";
}

static void pollOnline()
{
    std::vector<String> chunks = idChunks();
    if (chunks.empty()) return;
    std::vector<String> off;
    for (auto& ids : chunks) {
        JsonDocument d;
        if (!tuya("GET", "/v2.0/cloud/thing/batch?device_ids=" + ids, "", d)) continue;
        lastOnlineMs = millis();
        JsonArray arr = d["result"].is<JsonArray>() ? d["result"].as<JsonArray>() : d["result"]["list"].as<JsonArray>();
        Lock l(dataMtx);
        for (JsonObject o : arr) {
            const char* id = o["id"] | "";
            if (!*id) continue;
            if (!o["is_online"].isNull()) online[id] = o["is_online"].as<bool>();
            else if (!o["online"].isNull()) online[id] = o["online"].as<bool>();
        }
    }
    {
        Lock l(dataMtx);
        for (auto& p : online) if (!p.second) off.push_back(p.first);
    }
    // zbiorcze zapytanie potrafi podawać „offline” dla urządzeń, które działają (np. brama) –
    // dla takich sprawdzamy jeszcze pojedynczo
    for (auto& id : off) {
        JsonDocument d1;
        if (!tuya("GET", "/v1.0/devices/" + id, "", d1)) continue;
        JsonVariant r = d1["result"];
        bool on = r["online"] | false;
        if (!on) on = r["is_online"] | false;
        if (on) { Lock l2(dataMtx); online[id] = true; }
    }
}

// wysłanie komend; po sukcesie zapisuje wartości lokalnie, żeby panel od razu pokazał zmianę
// ---- sterowanie lokalne (dla urządzeń poza pulą sterowalnych w chmurze)
static std::set<String> localOnly;   // urządzenia, którym chmura odmawia sterowania

static bool localInfo(const String& tid, tl::Info& out)
{
    {
        Lock l(dataMtx);
        auto it = tl::infos.find(tid);
        if (it != tl::infos.end() && it->second.key.length() == 16 && !it->second.dp.empty()) { out = it->second; return true; }
        if (it != tl::infos.end() && millis() - it->second.triedMs < 60000) return false;
    }
    tl::Info inf;
    inf.triedMs = millis();
    JsonDocument d;
    if (tuya("GET", "/v1.0/devices/" + tid, "", d)) inf.key = (const char*)(d["result"]["local_key"] | "");
    JsonDocument m;
    if (tuya("GET", "/v2.0/cloud/thing/" + tid + "/model", "", m)) {
        JsonDocument md;
        if (!deserializeJson(md, (const char*)(m["result"]["model"] | "{}"))) {
            for (JsonObject sv : md["services"].as<JsonArray>())
                for (JsonObject pr : sv["properties"].as<JsonArray>()) {
                    const char* c = pr["code"] | "";
                    if (*c) inf.dp[c] = pr["abilityId"] | 0;
                }
        }
    }
    Lock l(dataMtx);
    tl::infos[tid] = inf;
    out = inf;
    return inf.key.length() == 16 && !inf.dp.empty();
}

static bool localCmd(const String& tid, JsonDocument& cmds)
{
    tl::Info inf;
    if (!localInfo(tid, inf)) { tl::lastErr = inf.key.length() != 16 ? "chmura nie podała klucza lokalnego" : "brak listy DP"; return false; }
    String ip, ver;
    {
        xSemaphoreTake(tl::mtx, portMAX_DELAY);
        auto it = tl::devs.find(tid);
        if (it != tl::devs.end()) { ip = it->second.ip; ver = it->second.ver; }
        xSemaphoreGive(tl::mtx);
    }
    if (!ip.length()) {
        tl::startScan(tid, inf.key);
        tl::lastErr = tl::scanMsg.length() ? tl::scanMsg : String("szukam urządzenia w sieci lokalnej – spróbuj za minutę");
        return false;
    }
    JsonDocument dps;
    for (JsonObject c : cmds["commands"].as<JsonArray>()) {
        const char* code = c["code"] | "";
        auto it = inf.dp.find(code);
        if (it == inf.dp.end() || !it->second) { tl::lastErr = String("brak DP dla ") + code; return false; }
        dps[String(it->second)] = c["value"];
    }
    bool r = tl::sendDps(tid, ip, ver, inf.key, dps.as<JsonObjectConst>());
    if (!r && tl::lastErr.startsWith("brak połączenia")) tl::forget(tid);  // adres się zmienił – następnym razem szukamy od nowa
    return r;
}

static bool sendCmd(const String& tid, JsonDocument& cmds)
{
    if (localOnly.count(tid)) {
        if (localCmd(tid, cmds)) {
            Lock l(dataMtx);
            JsonObject o = raw[tid].is<JsonObject>() ? raw[tid].as<JsonObject>() : raw[tid].to<JsonObject>();
            for (JsonObject c : cmds["commands"].as<JsonArray>()) o[(const char*)c["code"]] = c["value"];
            nextPollMs = millis() + 4000;
            return true;
        }
    }
    String body;
    serializeJson(cmds, body);
    JsonDocument d;
    bool ok = tuya("POST", "/v1.0/iot-03/devices/" + tid + "/commands", body, d);
    if (!ok) {
        // część urządzeń nie przyjmuje komend „standardowych” – próba przez model rzeczy (shadow properties)
        JsonDocument pr;
        for (JsonObject c : cmds["commands"].as<JsonArray>()) pr[(const char*)c["code"]] = c["value"];
        String props;
        serializeJson(pr, props);
        JsonDocument b2;
        b2["properties"] = props;
        String body2;
        serializeJson(b2, body2);
        JsonDocument d2;
        String e1 = lastErr;
        ok = tuya("POST", "/v2.0/cloud/thing/" + tid + "/shadow/properties/issue", body2, d2);
        if (!ok) lastErr = e1 + " | " + lastErr;
    }
    if (!ok && (lastErr.indexOf("1106") >= 0 || lastErr.indexOf("60001001") >= 0 || lastErr.indexOf("permission") >= 0)) {
        // chmura odmawia sterowania (limit puli) – wysyłamy w sieci lokalnej
        String ce = lastErr;
        localOnly.insert(tid);
        ok = localCmd(tid, cmds);
        lastErr = ok ? "" : ("lokalnie: " + tl::lastErr + " (chmura: " + ce + ")");
    }
    if (ok) {
        Lock l(dataMtx);
        JsonObject o = raw[tid].is<JsonObject>() ? raw[tid].as<JsonObject>() : raw[tid].to<JsonObject>();
        for (JsonObject c : cmds["commands"].as<JsonArray>()) o[(const char*)c["code"]] = c["value"];
        online[tid] = true;  // komenda przeszła – urządzenie jest w chmurze
        nextPollMs = millis() + 4000;  // dociągnij prawdziwy stan
    }
    return ok;
}

template <typename T>
static bool cmd1v(const String& tid, const char* code, T v)
{
    JsonDocument c;
    JsonObject o = c["commands"].add<JsonObject>();
    o["code"] = code;
    o["value"] = v;
    return sendCmd(tid, c);
}

// opóźnione komendy (np. wyłączenie przekaźnika po 1 s)
struct Delayed {
    String tid, code;
    bool val;
    uint32_t at;
};
static std::vector<Delayed> delayed;
// przywrócenie głośności domofonu po sygnale otwarcia drzwi
static const int BUZZ_VOL = 30;
static String volRestoreTid;
static int volRestoreVal = 100;
static uint32_t volRestoreAt = 0;

// ------------------------------------------------------------------ interpretacja stanu
static JsonVariantConst firstOf(JsonObjectConst o, std::initializer_list<const char*> codes, const char** found = nullptr)
{
    for (const char* c : codes)
        if (!o[c].isNull()) {
            if (found) *found = c;
            return o[c];
        }
    return JsonVariantConst();
}

static const char* switchCode(JsonObjectConst o)
{
    const char* f = "switch_1";
    firstOf(o, {"switch_1", "switch", "switch_led", "switch_on"}, &f);
    return f;
}

static float numVal(JsonVariantConst v, bool& ok)
{
    ok = false;
    if (v.is<float>() || v.is<int>() || v.is<long>()) {
        ok = true;
        return v.as<float>();
    }
    if (v.is<const char*>()) {
        const char* s = v.as<const char*>();
        if (s && *s) {
            ok = true;
            return atof(s);
        }
    }
    return 0;
}

static String lastRingVal;
static uint32_t ringUntil = 0, motionUntil = 0;
static uint32_t ringSeq = 0, motionSeq = 0;   // liczniki zdarzeń (panel otwiera podgląd przy nowym)
static String bellDiag;   // ostatnie wiadomości z domofonu: kod i opóźnienie chmury – do diagnostyki

// zmiana stanu wypchnięta przez chmurę (kolejka wiadomości): zapis do stanu i wykrycie dzwonka / ruchu
static void onPushStatus(const String& dev, JsonArrayConst st)
{
    bool isBell = dev == cfg.tid[devIndex("domofon")];
    bool ring = false, motion = false;
    {
        Lock l(dataMtx);
        JsonObject o = raw[dev].is<JsonObject>() ? raw[dev].as<JsonObject>() : raw[dev].to<JsonObject>();
        for (JsonObjectConst it : st) {
            const char* code = it["code"] | "";
            if (!*code) continue;
            String c = code;
            if (c.startsWith("event:")) {   // zdarzenie urządzenia, nie stan
                if (isBell) {
                    String ev = c.substring(6);
                    ev.toLowerCase();
                    if (ev.indexOf("doorbell") >= 0 || ev.indexOf("ring") >= 0 || ev.indexOf("call") >= 0) ring = true;
                    else motion = true;
                }
                continue;
            }
            o[code] = it["value"];
            if (!isBell) continue;
            {
                // opóźnienie: czas zdarzenia w urządzeniu (ms lub s) a chwila odebrania na płytce
                double t = it["time"] | (it["t"] | 0.0);
                if (t > 1e12) t /= 1000.0;
                time_t nowS = time(nullptr);
                String d = c;
                if (t > 1.6e9 && nowS > 1700000000) d += " +" + String((double)nowS - t, 0) + "s";
                struct tm tm;
                localtime_r(&nowS, &tm);
                char hb[10];
                strftime(hb, sizeof hb, "%H:%M:%S", &tm);
                bellDiag = String(hb) + " " + d + (bellDiag.length() ? " | " + bellDiag.substring(0, 90) : "");
            }
            if (c == "doorbell_active" || c == "doorbell_pic") ring = true;
            else if (c == "movement_detect_pic" || c == "alarm_message") motion = true;
            else if (c == "initiative_message") {
                // base64 z JSON-em: "cmd" mówi, co się stało (ipc_human, ipc_motion, ac_doorbell…)
                const char* v = it["value"] | "";
                size_t n = strlen(v), ol = 0;
                std::vector<unsigned char> b(n + 1);
                String js;
                if (!mbedtls_base64_decode(b.data(), b.size(), &ol, (const unsigned char*)v, n)) js = String((const char*)b.data(), ol);
                if (js.indexOf("doorbell") >= 0) ring = true;
                else motion = true;
            }
        }
    }
    uint32_t now = millis();
    if (ring) { ringUntil = now + 60000; ringSeq++; }
    else if (motion) { motionUntil = now + 30000; motionSeq++; }
}

// doorbell_pic: base64 z adresem URL (czasem z prefiksem / w JSON-ie) -> URL
static String picUrl(const char* v)
{
    if (!v || !*v) return "";
    if (strncmp(v, "http", 4) == 0) return v;
    size_t len = strlen(v), out = 0;
    std::vector<unsigned char> buf(len);
    if (mbedtls_base64_decode(buf.data(), buf.size(), &out, (const unsigned char*)v, len) != 0) return "";
    String d;
    d.concat((const char*)buf.data(), out);
    int i = d.indexOf("http");
    if (i < 0) return "";
    int e = i;
    while (e < (int)d.length() && d[e] != '"' && d[e] > ' ') e++;
    return d.substring(i, e);
}

static void buildState(JsonDocument& out)
{
    Lock l(dataMtx);
    uint32_t now = millis();
    for (int i = 0; i < NDEV; i++) {
        const PDev& p = PDEVS[i];
        const String& tid = cfg.tid[i];
        JsonObjectConst o = raw[tid].as<JsonObjectConst>();
        JsonObject s = out[p.id].to<JsonObject>();
        auto on = online.find(tid);
        if (on != online.end() && !on->second && !tl::seen(tid)) s["offline"] = true;
        if (o.isNull() && everPolled) s["offline"] = true;
        String k = p.kind;
        bool ok;
        if (k == "cover") {
            JsonVariantConst v = firstOf(o, {"percent_state", "percent_control", "position", "percent_state_1", "percent_control_1"});
            float pos = numVal(v, ok);
            if (ok) s["pos"] = cfg.coverInv ? 100 - pos : pos;
            else s["pos"] = 50;
        } else if (k == "gate") {
            JsonVariantConst v = firstOf(o, {"doorcontact_state", "door_contact_state", "door_state"});
            bool open = v.is<bool>() ? v.as<bool>() : (v.is<const char*>() && strcmp(v.as<const char*>(), "open") == 0);
            if (cfg.gateInv) open = !open;
            s["open"] = open;
            if (gateOpenBefore >= 0 && (int)open != gateOpenBefore) gateMovingUntil = 0;  // czujnik się zmienił
            s["moving"] = (int32_t)(gateMovingUntil - now) > 0;
        } else if (k == "door") {
            s["open"] = (bool)(firstOf(o, {"switch_1", "switch"}) | false);
        } else if (k == "light" || k == "fan" || k == "led" || k == "button") {
            s["on"] = (bool)(o[switchCode(o)] | false);
            if (k == "led") {
                const char* bc = nullptr;
                JsonVariantConst b = firstOf(o, {"bright_value_v2", "bright_value", "bright_value_1"}, &bc);
                float bv = numVal(b, ok);
                if (ok) s["bri"] = (int)round(strcmp(bc, "bright_value_v2") == 0 ? bv / 10 : bv * 100 / 255);
            }
        } else if (k == "valve") {
            bool vo = (bool)(firstOf(o, {"switch", "switch_1"}) | false);
            s["on"] = vo;
            int left = 0;
            float cd = numVal(firstOf(o, {"countdown_1", "countdown", "countdown_left"}), ok);
            if (ok && cd > 0) left = (int)ceil(cd / 60);
            if (!left && valveOffAt && (int32_t)(valveOffAt - now) > 0) left = (valveOffAt - now + 59999) / 60000;
            if (vo && left) s["left"] = left;
        } else if (k == "th") {
            float t = numVal(firstOf(o, {"va_temperature", "temp_current", "temperature", "temp_value"}), ok);
            if (ok) {
                if (fabs(t) > 60) t /= 10;
                s["t"] = round(t * 10) / 10;
            }
            float h = numVal(firstOf(o, {"va_humidity", "humidity_value", "humidity"}), ok);
            if (ok) {
                if (h > 100) h /= 10;
                s["h"] = round(h);
            }
        } else if (k == "presence") {
            JsonVariantConst v = firstOf(o, {"presence_state", "pir", "presence"});
            s["on"] = v.is<bool>() ? v.as<bool>() : (v.is<const char*>() && strcmp(v.as<const char*>(), "none") != 0);
        } else if (k == "motion") {
            JsonVariantConst v = firstOf(o, {"pir", "presence_state", "pir_state"});
            s["on"] = v.is<bool>() ? v.as<bool>() : (v.is<const char*>() && strcmp(v.as<const char*>(), "none") != 0);
        } else if (k == "vacuum") {
            // surowe kody stanu – odkurzacz Matter w Tuya ma nietypowe kody, panel pokazuje je wprost
            JsonObject r = s["raw"].to<JsonObject>();
            for (JsonPairConst kv : o) r[kv.key()] = kv.value();
        } else if (k == "intercom") {
            // zdjęcie z dzwonka: doorbell_pic / movement_detect_pic zawiera adres zdjęcia zakodowany base64
            JsonVariantConst pic = firstOf(o, {"doorbell_pic", "movement_detect_pic", "alarm_message"});
            if (pic.is<const char*>()) {
                String u = picUrl(pic.as<const char*>());
                if (u.length()) s["img"] = u;
            }
            // moment ostatniego dzwonka (sekundy) – nowa wartość = ktoś dzwonił
            JsonVariantConst act = o["doorbell_active"];
            if (!act.isNull()) {
                String a = act.as<String>();
                if (a.length() && a != lastRingVal) {
                    if (lastRingVal.length() && (int32_t)(ringUntil - now) <= 0) { ringUntil = now + 60000; ringSeq++; }
                    lastRingVal = a;
                }
                time_t rt = (time_t)atol(a.c_str());
                if (rt > 1700000000) {
                    struct tm tm;
                    localtime_r(&rt, &tm);
                    char b[16];
                    strftime(b, sizeof b, "%d.%m %H:%M", &tm);
                    s["last"] = b;
                }
            }
            s["ring"] = (int32_t)(ringUntil - now) > 0;
            s["motion"] = (int32_t)(motionUntil - now) > 0;
            s["rseq"] = ringSeq;
            s["mseq"] = motionSeq;
            JsonObject m = s["mq"].to<JsonObject>();   // powiadomienia na żywo z chmury
            m["on"] = (bool)mq::connected;
            m["n"] = mq::msgs;
            if (mq::err.length()) m["err"] = mq::err;
            m["heap"] = ESP.getFreeHeap() / 1024;
            m["blk"] = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) / 1024;
            if (bellDiag.length()) m["last"] = bellDiag;
        }
    }
    if (fusionOk && !energy.isNull()) {
        out["_energy"] = energy;
        out["_energy"]["age_s"] = (now - lastFusionMs) / 1000;
    }
}

// ------------------------------------------------------------------ obsługa komend z panelu
// ---- sceny „Dotknij, aby uruchomić” z aplikacji Tuya (działają mimo limitu puli sterowalnych urządzeń)
static String homeId;
static String sceneErr;
static JsonDocument sceneList;   // [{id,name}]
static uint32_t sceneListMs = 0;

static bool loadScenes()
{
    if (sceneListMs && millis() - sceneListMs < 300000) return true;
    if (!homeId.length()) {
        String uid;
        for (int i = 0; i < NDEV && !uid.length(); i++) {
            if (!cfg.tid[i].length()) continue;
            JsonDocument d;
            if (tuya("GET", "/v1.0/devices/" + cfg.tid[i], "", d)) uid = (const char*)(d["result"]["uid"] | "");
        }
        if (!uid.length()) { sceneErr = "brak uid konta: " + lastErr; return false; }
        JsonDocument h;
        if (!tuya("GET", "/v1.0/users/" + uid + "/homes", "", h)) { sceneErr = "lista domów: " + lastErr; return false; }
        JsonVariant r = h["result"];
        JsonVariant first = r.is<JsonArray>() ? r[0].as<JsonVariant>() : r["list"][0].as<JsonVariant>();
        homeId = String((long long)(first["home_id"] | 0LL));
        if (homeId == "0") { homeId = ""; sceneErr = "nie znaleziono domu w koncie Tuya"; return false; }
    }
    JsonDocument sc;
    if (!tuya("GET", "/v1.1/homes/" + homeId + "/scenes", "", sc)) { sceneErr = "lista scen: " + lastErr; return false; }
    sceneList.clear();
    JsonArray out = sceneList.to<JsonArray>();
    JsonVariant r = sc["result"];
    JsonArray arr = r.is<JsonArray>() ? r.as<JsonArray>() : r["list"].as<JsonArray>();
    for (JsonObject x : arr) {
        JsonObject o = out.add<JsonObject>();
        const char* sid = x["scene_id"] | "";
        if (!*sid) sid = x["id"] | "";
        o["id"] = sid;
        o["name"] = x["name"] | "";
    }
    sceneListMs = millis();
    return true;
}

static bool runScene(const char* key)
{
    if (!loadScenes()) return false;
    String id;
    for (JsonObject x : sceneList.as<JsonArray>()) {
        String n = x["name"] | "";
        n.toLowerCase();
        if (n.indexOf(key) >= 0) { id = (const char*)(x["id"] | ""); break; }
    }
    if (!id.length()) { sceneErr = String("brak sceny z nazwą zawierającą „") + key + "” w aplikacji Tuya"; return false; }
    JsonDocument d;
    if (!tuya("POST", "/v1.0/homes/" + homeId + "/scenes/" + id + "/trigger", "", d)) { sceneErr = "uruchomienie sceny: " + lastErr; return false; }
    sceneErr = "";
    return true;
}

static String handleCommand(const String& id, const String& c, JsonVariantConst val, String& url)
{
    int i = devIndex(id);
    if (i < 0) return "nieznane urządzenie";
    String k = PDEVS[i].kind;
    String tid = cfg.tid[i];
    JsonDocument snap;  // kopia kodów, żeby nie trzymać blokady podczas zapytania
    {
        Lock l(dataMtx);
        snap.set(raw[tid]);
    }
    JsonObjectConst o = snap.as<JsonObjectConst>();
    bool ok = false;
    if (k == "cover") {
        // różne sterowniki rolet używają różnych kodów – wybór na podstawie tego, co zgłasza urządzenie
        if (c == "open" || c == "close" || c == "stop") {
            const char* cc = "control";
            firstOf(o, {"control", "control_1", "mach_operate"}, &cc);
            const char* cv = c.c_str();
            if (strcmp(cc, "mach_operate") == 0) cv = c == "open" ? "FZ" : c == "close" ? "ZZ" : "STOP";
            ok = cmd1v(tid, cc, cv);
            if (!ok && strcmp(cc, "control") == 0) ok = cmd1v(tid, "control_1", cv);
        } else if (c == "pos") {
            int v = constrain((int)(val | 50), 0, 100);
            if (cfg.coverInv) v = 100 - v;
            const char* pc = "percent_control";
            firstOf(o, {"percent_control", "percent_control_1", "position"}, &pc);
            ok = cmd1v(tid, pc, v);
            if (!ok && strcmp(pc, "percent_control") == 0) ok = cmd1v(tid, "percent_control_1", v);
        }
    } else if (k == "light" || k == "fan" || k == "led") {
        if (c == "on" || c == "off") ok = cmd1v(tid, id == "sw_gar" ? "switch_1" : switchCode(o), c == "on");
        else if (c == "bri") {
            int v = constrain((int)(val | 50), 1, 100);
            if (!o["bright_value_v2"].isNull()) ok = cmd1v(tid, "bright_value_v2", v * 10);
            else ok = cmd1v(tid, "bright_value", v * 255 / 100);
        }
    } else if (k == "valve") {
        const char* sc = "switch";
        firstOf(o, {"switch", "switch_1"}, &sc);
        if (c == "run") {
            int mins = constrain((int)(val | 10), 1, 120);
            ok = cmd1v(tid, sc, true);
            const char* cc = nullptr;
            firstOf(o, {"countdown_1", "countdown"}, &cc);
            if (ok && cc) cmd1v(tid, cc, mins * 60);
            valveOffAt = millis() + mins * 60000UL;
            if (!valveOffAt) valveOffAt = 1;
        } else if (c == "off") {
            ok = cmd1v(tid, sc, false);
            valveOffAt = 0;
        }
    } else if (k == "door" || (k == "intercom" && c == "unlock")) {
        ok = cmd1v(cfg.tid[devIndex("drzwi")], "switch_1", true);  // przekaźnik ma inching
        if (ok) {
            // krótki sygnał buzzera w domofonie jako potwierdzenie otwarcia
            String dt = cfg.tid[devIndex("domofon")];
            const char* bc = "siren_switch";
            int vol = -1;
            {
                Lock l(dataMtx);
                JsonObjectConst ob = raw[dt].as<JsonObjectConst>();
                firstOf(ob, {"siren_switch", "buzzer_switch", "alarm_siren_switch", "siren"}, &bc);
                if (ob["basic_device_volume"].is<int>()) vol = ob["basic_device_volume"].as<int>();
                if (volRestoreAt) vol = volRestoreVal;  // poprzednie ściszenie jeszcze nie cofnięte
            }
            String e0 = lastErr;
            if (dt.length()) {
                // sygnał ciszej: na chwilę zmniejszamy głośność domofonu, potem przywracamy
                bool quiet = vol > BUZZ_VOL && cmd1v(dt, "basic_device_volume", BUZZ_VOL);
                if (cmd1v(dt, bc, true)) {
                    delay(100);
                    cmd1v(dt, bc, false);
                }
                if (quiet) {
                    Lock l(dataMtx);
                    volRestoreTid = dt;
                    volRestoreVal = vol;
                    volRestoreAt = millis() + 3500;
                    if (!volRestoreAt) volRestoreAt = 1;
                }
            }
            lastErr = e0;
        }
    } else if (k == "gate" && (c == "toggle" || c == "gopen" || c == "gclose")) {
        gateMovingUntil = 0;
        gateOpenBefore = -1;
        if (cfg.gateCmd == 1) {
            String gm = cfg.tid[devIndex("sw_gar")];
            ok = cmd1v(gm, "switch_2", true);
            if (ok) {
                Lock l(dataMtx);
                delayed.push_back({gm, "switch_2", false, millis() + 1000});
            }
        } else if (cfg.gateCmd == 2) {
            ok = cmd1v(cfg.tid[devIndex("przycisk")], "switch_1", true);
        } else if (!o["door_control_1"].isNull()) {
            // sterownik bramy Tuya: polecenie „open”/„close” wg czujnika (switch_1 bywa stale włączony i nic nie robi)
            // osobne polecenia otwierania i zamykania; „toggle” zgaduje kierunek z czujnika
            bool wantOpen;
            if (c == "gopen") wantOpen = true;
            else if (c == "gclose") wantOpen = false;
            else {
                JsonDocument st;
                buildState(st);
                wantOpen = !(st["brama"]["open"] | false);
            }
            ok = cmd1v(tid, "door_control_1", wantOpen ? "open" : "close");
        } else {
            bool cur = o["switch_1"] | false;
            ok = cmd1v(tid, "switch_1", !cur);
        }
        if (!ok && cfg.gateCmd == 0 && c == "toggle") {
            // chmura i sieć lokalna zawiodły – scena „Brama” z aplikacji Tuya
            String e = lastErr;
            ok = runScene("brama");
            lastErr = ok ? "" : ("scena: " + sceneErr + " | " + e);
        }
        if (ok) {
            JsonDocument s;
            buildState(s);
            gateOpenBefore = s["brama"]["open"] | false;
            gateMovingUntil = millis() + 40000;
            nextPollMs = millis() + 20000;  // sprawdź czujnik po 20 s
        }
    } else if (k == "intercom" && c == "live") {
        // dzwonek na baterii śpi – próba wybudzenia (kilka razy co 200 ms), potem chwila na start kamery
        // zawsze budzimy – zapamiętany stan „nie śpi” bywa nieaktualny (odczyt co kilkadziesiąt sekund),
        // a uśpiona kamera startuje dopiero po wybudzeniu; na start obrazu czeka odtwarzacz (ponawia co 0,3 s)
        // szybkie budzenie przez MQTT (jak aplikacja Tuya), a dla pewności także poleceniem
        uint32_t t0 = millis();
        bool aw = o["wireless_awake"] | false;
        bool mq = rtc::connected && rtc::wake(tid);
        if (!mq && !o["wireless_awake"].isNull()) cmd1v(tid, "wireless_awake", true);
        JsonDocument d;
        for (int a = 0; a < 2 && !ok; a++) {   // jedna powtórka przy chwilowym błędzie połączenia
            if (tuya("POST", "/v1.0/devices/" + tid + "/stream/actions/allocate", "{\"type\":\"hls\"}", d)) {
                url = d["result"]["url"] | "";
                ok = url.length() > 0;
            } else delay(300);
        }
        liveInfo = String("kamera ") + (aw ? "nie spała" : "spała") + ", budzenie " + (mq ? "MQTT" : "poleceniem") + ", adres po " + String((millis() - t0) / 100 / 10.0, 1) + " s";
    } else {
        return "nieobsługiwana komenda";
    }
    return ok ? "" : (lastErr.length() ? lastErr : String("błąd"));
}

// ------------------------------------------------------------------ energia z Fusion (lokalnie, bez limitów)

static void pollFusion()
{
    lastFusionMs = millis();
    if (cfg.fusion.isEmpty()) {
        fusionOk = false;
        return;
    }
    JsonDocument filter;
    JsonObject fl = filter["live"].to<JsonObject>();
    for (const char* k : {"hoy_w", "se_w", "total_w", "grid_w", "se_valid", "hoy_producing"}) fl[k] = true;
    JsonObject ft = filter["today"].to<JsonObject>();
    for (const char* k : {"h", "s", "e", "i"}) ft[k] = true;
    filter["energa"]["enabled"] = true;
    filter["energa"]["today"]["date"] = true;
    filter["energa"]["today"]["imp"] = true;
    filter["energa"]["today"]["exp"] = true;

    WiFiClient wc;
    HTTPClient http;
    http.useHTTP10(true);
    http.setTimeout(8000);
    if (!http.begin(wc, "http://" + cfg.fusion + "/api/history")) {
        fusionOk = false;
        fusionErr = "zły adres Fusion";
        return;
    }
    int code = http.GET();
    if (code != 200) {
        fusionOk = false;
        fusionErr = code == 401 ? "Fusion wymaga hasła (włącz dostęp tylko do odczytu)" : "Fusion: HTTP " + String(code);
        http.end();
        return;
    }
    JsonDocument d;
    DeserializationError e = deserializeJson(d, http.getStream(), DeserializationOption::Filter(filter));
    http.end();
    if (e) {
        fusionOk = false;
        fusionErr = String("Fusion: ") + e.c_str();
        return;
    }
    d["age_s"] = 0;
    {
        Lock l(dataMtx);
        energy = d;
    }
    fusionOk = true;
    fusionErr = "";
}

// ------------------------------------------------------------------ aktualizacja z GitHuba
static volatile int updReq = 0;  // 1 sprawdź, 2 zainstaluj
static String updState = "idle", updMsg, updLatestTag, updAssetUrl;
static int updLatest = 0;
static uint32_t updDone = 0, updTotal = 0;

static void updCheck()
{
    updState = "checking";
    String resp;
    int st = 0;
    std::vector<std::pair<String, String>> h = {{"User-Agent", "PanelDomu"}, {"Accept", "application/vnd.github+json"}};
    if (!httpsReq("GET", "https://api.github.com/repos/" FW_REPO "/releases/latest", "", h, resp, st, 60000) || st != 200) {
        updState = "error";
        updMsg = "GitHub: brak odpowiedzi (HTTP " + String(st) + ")";
        return;
    }
    JsonDocument filter;
    filter["tag_name"] = true;
    filter["assets"][0]["name"] = true;
    filter["assets"][0]["browser_download_url"] = true;
    JsonDocument d;
    if (deserializeJson(d, resp, DeserializationOption::Filter(filter))) {
        updState = "error";
        updMsg = "GitHub: zła odpowiedź";
        return;
    }
    updLatestTag = d["tag_name"] | "";
    String t = updLatestTag;
    while (t.length() && !isDigit(t[0])) t.remove(0, 1);
    updLatest = t.toInt();
    updAssetUrl = "";
    for (JsonObject a : d["assets"].as<JsonArray>())
        if (strcmp(a["name"] | "", FW_ASSET) == 0) updAssetUrl = a["browser_download_url"] | "";
    updState = updLatest > FW_VERSION ? "available" : "uptodate";
    updMsg = "";
}

static void updInstall()
{
    if (updAssetUrl.isEmpty()) updCheck();
    if (updAssetUrl.isEmpty()) {
        updState = "error";
        updMsg = "W wydaniu brak pliku " FW_ASSET;
        return;
    }
    updState = "downloading";
    String url = updAssetUrl;
    int st = 0;
    if (tlsBeforeConnect) tlsBeforeConnect();
    esp_http_client_config_t c = {};
    c.url = url.c_str();
    c.crt_bundle_attach = esp_crt_bundle_attach;
    c.timeout_ms = 20000;
    c.buffer_size = 4096;
    c.buffer_size_tx = 4096;  // długie, podpisane adresy z GitHuba po przekierowaniu
    c.user_agent = "PanelDomu";
    esp_http_client_handle_t h = esp_http_client_init(&c);
    for (int hop = 0; h && hop < 6; hop++) {
        if (esp_http_client_open(h, 0) != ESP_OK) {
            st = -1;
            break;
        }
        int64_t len = esp_http_client_fetch_headers(h);
        st = esp_http_client_get_status_code(h);
        if (st >= 300 && st < 400) {
            // przekierowanie (GitHub → serwer plików): biblioteka zapamiętała Location z odpowiedzi
            esp_http_client_set_redirection(h);
            esp_http_client_close(h);
            continue;
        }
        updTotal = len > 0 ? (uint32_t)len : 0;
        break;
    }
    if (!h || st != 200) {
        if (h) {
            esp_http_client_close(h);
            esp_http_client_cleanup(h);
    mq::resumeSoon();
        }
        updState = "error";
        updMsg = "Pobieranie nie powiodło się (HTTP " + String(st) + ")";
        return;
    }
    if (!Update.begin(updTotal ? updTotal : UPDATE_SIZE_UNKNOWN)) {
        updState = "error";
        updMsg = "Za mało miejsca na aktualizację";
        esp_http_client_close(h);
        esp_http_client_cleanup(h);
    mq::resumeSoon();
        return;
    }
    updDone = 0;
    static uint8_t buf[2048];
    int n;
    while ((n = esp_http_client_read(h, (char*)buf, sizeof buf)) > 0) {
        if (Update.write(buf, n) != (size_t)n) break;
        updDone += n;
    }
    esp_http_client_close(h);
    esp_http_client_cleanup(h);
    mq::resumeSoon();
    if ((updTotal && updDone != updTotal) || !Update.end(true)) {
        Update.abort();
        updState = "error";
        updMsg = "Aktualizacja przerwana – stara wersja zostaje";
        return;
    }
    updState = "done";
    updMsg = "Zainstalowano, restart…";
    delay(1500);
    ESP.restart();
}

// ------------------------------------------------------------------ zadanie w tle: chmura Tuya + aktualizacje
static bool isNight()
{
    if (!timeValid()) return false;
    time_t t = time(nullptr);
    struct tm tm;
    localtime_r(&t, &tm);
    return tm.tm_hour >= 23 || tm.tm_hour < 6;
}

static void bgTask(void*)
{
    uint32_t lastUpdCheck = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(250));
        if (updReq) {
            int r = updReq;
            updReq = 0;
            if (r == 2) updInstall();
            else updCheck();
        }
        if (WiFi.status() != WL_CONNECTED) continue;
        uint32_t now = millis();
        // połączenie z szyną MQTT Tuya trzymane w gotowości – podgląd z domofonu startuje od razu
        {
            // połączenie MQTT wyłączone: ten dzwonek nie obsługuje WebRTC ani budzenia przez MQTT,
            // a stałe połączenie szyfrowane zabierało pamięć potrzebną do zapytań do chmury
            // domofon ma stałe zasilanie: gdy panel jest otwarty, kamera jest co 2 min budzona przez MQTT
            // (bez zapytań do API chmury), dzięki czemu podgląd startuje od razu
            // utrzymywanie podglądu w gotowości robi przeglądarka panelu („rozgrzany” strumień HLS)
        }
        // opóźnione wyłączenia
        std::vector<Delayed> due;
        {
            Lock l(dataMtx);
            for (size_t i = 0; i < delayed.size();) {
                if ((int32_t)(now - delayed[i].at) >= 0) {
                    due.push_back(delayed[i]);
                    delayed.erase(delayed.begin() + i);
                } else {
                    i++;
                }
            }
        }
        for (auto& d : due) cmd1v(d.tid, d.code.c_str(), d.val);
        if (volRestoreAt && (int32_t)(now - volRestoreAt) >= 0) {
            String t;
            int v;
            {
                Lock l(dataMtx);
                t = volRestoreTid;
                v = volRestoreVal;
                volRestoreAt = 0;
            }
            String e0 = lastErr;
            cmd1v(t, "basic_device_volume", v);
            lastErr = e0;
        }
        // zawór: wyłącz po czasie, jeśli urządzenie samo nie ma odliczania
        if (valveOffAt && (int32_t)(now - valveOffAt) >= 0) {
            valveOffAt = 0;
            int vi = devIndex("podl");
            JsonDocument snap;
            {
                Lock l(dataMtx);
                snap.set(raw[cfg.tid[vi]]);
            }
            const char* sc = "switch";
            firstOf(snap.as<JsonObjectConst>(), {"switch", "switch_1"}, &sc);
            cmd1v(cfg.tid[vi], sc, false);
        }
        if (!lastPollMs || (int32_t)(now - nextPollMs) >= 0) {
            uint32_t iv = (isNight() ? cfg.pollNight : cfg.pollDay) * 1000UL;
            // gdy działają powiadomienia na żywo, odpytywanie jest tylko zapasowe – rzadziej (mniej zapytań i przerw)
            if (mq::msgs > 0 && (mq::connected || mq::paused())) iv = max<uint32_t>(iv, 600000UL);
            nextPollMs = now + iv;
            pollStatus();
            if (!lastOnlineMs || now - lastOnlineMs > 30UL * 60000UL) pollOnline();
        }
        if (!lastFusionMs || now - lastFusionMs > 30000UL) pollFusion();
        if (timeValid() && (!lastUpdCheck || now - lastUpdCheck > 24UL * 3600000UL) && now > 120000) {
            lastUpdCheck = now;
            updCheck();
        }
        if (usageCount != usageSaved && now % 600000 < 300) saveUsage();
    }
}

// ------------------------------------------------------------------ serwer WWW
static bool apMode = false;

static void sendJson(JsonDocument& d, int code = 200)
{
    String s;
    serializeJson(d, s);
    server.sendHeader("Cache-Control", "no-store");
    server.send(code, "application/json", s);
}

static void routes()
{
    server.on("/", HTTP_GET, [] {
        if (apMode && WiFi.status() != WL_CONNECTED) {
            server.sendHeader("Location", "/setup");
            server.send(302);
            return;
        }
        // skompresowana strona + ETag: po powrocie z ustawień przeglądarka bierze ją z pamięci podręcznej
        String et = "\"pd" + String(FW_VERSION) + "\"";
        if (server.header("If-None-Match") == et) { server.send(304); return; }
        server.sendHeader("ETag", et);
        server.sendHeader("Cache-Control", "no-cache");
        server.sendHeader("Content-Encoding", "gzip");
        server.send_P(200, "text/html; charset=utf-8", (PGM_P)INDEX_GZ, INDEX_GZ_END - INDEX_GZ);
    });
    server.on("/setup", HTTP_GET, [] { server.send_P(200, "text/html; charset=utf-8", SETUP_HTML); });
    {
        static const char* hk[] = {"If-None-Match"};
        server.collectHeaders(hk, 1);
    }
    server.on("/hls.js", HTTP_GET, [] {
        server.sendHeader("Content-Encoding", "gzip");
        server.sendHeader("Cache-Control", "max-age=31536000");
        server.send_P(200, "application/javascript", (PGM_P)HLS_GZ, HLS_GZ_END - HLS_GZ);
    });

    server.on("/api/state", HTTP_GET, [] {
        lastClientMs = millis();
        JsonDocument d;
        buildState(d);
        atv::keep();
        for (int i = 0; i < 2; i++) {
            const atv::TV& v = atv::tvs[i];
            JsonObject t = d[i == 0 ? String("tv") : "tv" + String(i + 1)].to<JsonObject>();
            t["paired"] = v.paired;
            t["ip"] = v.ip;
            if (v.power >= 0) t["on"] = v.power == 1;
            if (v.app.length()) t["app"] = v.app;
            if (v.vol >= 0) { t["vol"] = v.vol; t["volmax"] = v.volMax; t["muted"] = v.muted; }
            if (i == atv::cur && atv::err.length()) t["err"] = atv::err;
        }
        {   // Philips (pokój Nikoli) – JointSpace
            JsonObject t = d["tv3"].to<JsonObject>();
            t["paired"] = ph::paired;
            t["ip"] = ph::ip;
            if (ph::power >= 0) t["on"] = ph::power == 1;
            if (ph::channel.length()) t["channel"] = ph::channel;
            if (ph::app.length()) t["app"] = ph::app;
            if (ph::vol >= 0) { t["vol"] = ph::vol; t["volmax"] = ph::volMax; t["muted"] = ph::muted; }
            if (ph::err.length()) t["err"] = ph::err;
        }
        md::toJson(d["klima"].to<JsonObject>());   // klimatyzator Kaisai (Midea)
        sendJson(d);
    });

    // ---- WebRTC dla domofonu (sygnalizacja przez płytkę)
    server.on("/api/rtc/start", HTTP_POST, [] {
        JsonDocument in, out;
        deserializeJson(in, server.arg("plain"));
        int i = devIndex(in["id"] | "domofon");
        bool ok = i >= 0 && rtc::start(cfg.tid[i], out);
        out["ok"] = ok;
        if (!ok) out["error"] = rtc::err;
        sendJson(out, ok ? 200 : 502);
    });
    server.on("/api/rtc/offer", HTTP_POST, [] {
        JsonDocument in, out;
        deserializeJson(in, server.arg("plain"));
        bool ok = rtc::offer(in["sid"] | "", in["sdp"] | "");
        out["ok"] = ok;
        if (!ok) out["error"] = rtc::err;
        sendJson(out, ok ? 200 : 502);
    });
    server.on("/api/rtc/cand", HTTP_POST, [] {
        JsonDocument in, out;
        deserializeJson(in, server.arg("plain"));
        out["ok"] = rtc::candidate(in["sid"] | "", in["c"] | "");
        sendJson(out);
    });
    server.on("/api/rtc/poll", HTTP_GET, [] {
        JsonDocument out;
        rtc::poll(server.arg("sid"), out);
        sendJson(out);
    });
    server.on("/api/rtc/stop", HTTP_POST, [] {
        JsonDocument in, out;
        deserializeJson(in, server.arg("plain"));
        rtc::stop(in["sid"] | "");
        out["ok"] = true;
        sendJson(out);
    });
    server.on("/api/active", HTTP_POST, [] {
        lastActiveMs = millis();
        server.send(204);
    });
    server.on("/api/rtc/status", HTTP_GET, [] {
        JsonDocument out;
        out["mqtt"] = rtc::connected;
        out["error"] = rtc::err;
        out["cam"] = rtc::cam.id;
        out["lowpower"] = rtc::cam.lowPower;
        out["hevc"] = rtc::cam.hevc;
        out["key"] = rtc::cam.localKey.length() > 0;
        out["heap"] = ESP.getFreeHeap();
        out["webrtc"] = !rtc::unsupported;
        uint32_t nw = millis();
        if (rtc::wakeSentMs) out["wake_sent_s"] = (nw - rtc::wakeSentMs) / 1000;
        if (rtc::wakeAckMs) out["wake_ack_s"] = (nw - rtc::wakeAckMs) / 1000;
        if (rtc::lpMsgMs) { out["lp_msg_s"] = (nw - rtc::lpMsgMs) / 1000; out["lp_dps"] = rtc::lpLast; }
        if (lastClientMs) out["client_s"] = (nw - lastClientMs) / 1000;
        if (lastActiveMs) out["active_s"] = (nw - lastActiveMs) / 1000;
        sendJson(out);
    });

    server.on("/api/cmd", HTTP_POST, [] {
        JsonDocument in, out;
        if (deserializeJson(in, server.arg("plain"))) {
            out["error"] = "zły JSON";
            sendJson(out, 400);
            return;
        }
        String url;
        String err;
        String tvId = in["id"] | "";
        if (tvId == "klima") {   // klimatyzator Midea – lokalnie
            String c = in["cmd"] | "";
            if (!md::command(c, in["val"])) err = md::err.length() ? md::err : String("błąd");
        } else if (tvId == "tv3") {   // Philips
            String c = in["cmd"] | "";
            int kv = in["val"] | 0;
            bool ok = false;
            const char* kn = kv == 26 ? "Standby" : kv == 24 ? "VolumeUp" : kv == 25 ? "VolumeDown" : kv == 164 ? "Mute" : kv == 19 ? "CursorUp" :
                             kv == 20 ? "CursorDown" : kv == 21 ? "CursorLeft" : kv == 22 ? "CursorRight" : kv == 23 ? "Confirm" : kv == 4 ? "Back" :
                             kv == 3 ? "Home" : kv == 166 ? "ChannelStepUp" : kv == 167 ? "ChannelStepDown" : nullptr;
            if (c == "pair") ok = ph::pairStart();
            else if (c == "code") ok = ph::pairCode(String(in["val"] | ""));
            else if (c == "key" && kn) { ok = ph::key(kn); if (ok && kv == 26) ph::power = ph::power == 1 ? 0 : 1; }
            else if (c == "status") { ph::status(); ok = true; }
            else if (c == "ip") { ph::ip = String(in["val"] | ""); ph::save(); ok = true; }
            else { ph::err = "ta funkcja nie jest dostępna w telewizorze Philips"; }
            if (!ok) err = ph::err.length() ? ph::err : String("błąd");
        } else if (tvId == "tv" || tvId == "tv2") {
            String c = in["cmd"] | "";
            bool ok = false;
            int ti = tvId == "tv" ? 0 : tvId.substring(2).toInt() - 1;
            atv::keep();
            atv::use(c == "code" ? atv::pairIdx : ti);
            int kv = in["val"] | 0;
            if (c == "pair") ok = atv::pairStart();
            else if (c == "code") ok = atv::pairCode(String(in["val"] | ""));
            else if (c == "key") ok = atv::session({atv::Act{kv, ""}}, false);
            else if (c == "app") ok = atv::session({atv::Act{0, String(in["val"] | "")}}, true);
            else if (c == "status") { atv::session({}); ok = true; }
            else if (c == "ip") { atv::ip = String(in["val"] | ""); atv::saveState(); ok = true; }
            if (!ok) err = atv::err.length() ? atv::err : String("błąd");
            atv::keep();
        } else
            err = handleCommand(in["id"] | "", in["cmd"] | "", in["val"], url);
        out["ok"] = err.isEmpty();
        if (err.length()) out["error"] = err;
        if (url.length()) out["url"] = url;
        if (String(in["cmd"] | "") == "live") out["info"] = liveInfo;
        sendJson(out, err.isEmpty() ? 200 : 502);
    });

    server.on("/api/layout", HTTP_GET, [] {
        File f = LittleFS.open("/layout.json", "r");
        if (!f) {
            server.send(200, "application/json", "{}");
            return;
        }
        server.streamFile(f, "application/json");
        f.close();
    });
    server.on("/api/layout", HTTP_POST, [] {
        JsonDocument d;
        if (deserializeJson(d, server.arg("plain")) || !d.is<JsonObject>()) {
            server.send(400, "application/json", "{\"ok\":false}");
            return;
        }
        File f = LittleFS.open("/layout.json", "w");
        if (f) {
            serializeJson(d, f);
            f.close();
        }
        server.send(200, "application/json", "{\"ok\":true}");
    });

    server.on("/api/config", HTTP_GET, [] {
        JsonDocument d;
        {
            Lock l(dataMtx);
            d["version"] = FW_VERSION;
            d["asset"] = FW_ASSET;
            d["ssid"] = cfg.ssid;
            d["has_pass"] = cfg.pass.length() > 0;
            d["cid"] = cfg.cid;
            d["has_secret"] = cfg.secret.length() > 0;
            d["host"] = cfg.host;
            d["poll_day"] = cfg.pollDay;
            d["poll_night"] = cfg.pollNight;
            d["gate_cmd"] = cfg.gateCmd;
            d["cover_inv"] = cfg.coverInv;
            d["gate_inv"] = cfg.gateInv;
            d["fusion"] = cfg.fusion;
            d["fusion_ok"] = fusionOk;
            d["fusion_error"] = fusionErr;
            d["ip"] = WiFi.localIP().toString();
            d["rssi"] = WiFi.RSSI();
            d["ap"] = apMode;
            d["time_ok"] = timeValid();
            d["token_ok"] = token.length() > 0;
            d["poll_ok"] = pollOk;
            d["last_poll_s"] = lastPollMs ? (millis() - lastPollMs) / 1000 : -1;
            d["next_poll_s"] = (int32_t)(nextPollMs - millis()) / 1000;
            d["error"] = lastErr;
            d["usage"] = usageCount;
            d["usage_month"] = usageMonth;
            d["uptime_s"] = millis() / 1000;
            d["heap"] = ESP.getFreeHeap();
            JsonArray a = d["devices"].to<JsonArray>();
            for (int i = 0; i < NDEV; i++) {
                JsonObject o = a.add<JsonObject>();
                o["id"] = PDEVS[i].id;
                o["kind"] = PDEVS[i].kind;
                o["tid"] = cfg.tid[i];
                auto on = online.find(cfg.tid[i]);
                if (on != online.end()) o["online"] = on->second;
                o["codes"] = raw[cfg.tid[i]].size();
            }
        }
        sendJson(d);
    });

    server.on("/api/config", HTTP_POST, [] {
        JsonDocument in;
        if (deserializeJson(in, server.arg("plain"))) {
            server.send(400, "application/json", "{\"ok\":false}");
            return;
        }
        bool wifiChanged = false;
        {
            Lock l(dataMtx);
            if (in["ssid"].is<const char*>()) {
                String s = in["ssid"].as<String>();
                s.trim();
                if (s != cfg.ssid) wifiChanged = true;
                cfg.ssid = s;
            }
            if (in["pass"].is<const char*>() && strlen(in["pass"]) > 0) {
                cfg.pass = in["pass"].as<String>();
                wifiChanged = true;
            }
            if (in["cid"].is<const char*>()) {
                String s = in["cid"].as<String>();
                s.trim();
                if (s != cfg.cid) token = "";
                cfg.cid = s;
            }
            if (in["secret"].is<const char*>() && strlen(in["secret"]) > 0) {
                cfg.secret = in["secret"].as<String>();
                cfg.secret.trim();
                token = "";
            }
            if (in["host"].is<const char*>()) {
                cfg.host = in["host"].as<String>();
                token = "";
            }
            if (!in["poll_day"].isNull()) cfg.pollDay = constrain(in["poll_day"].as<int>(), 30, 3600);
            if (!in["poll_night"].isNull()) cfg.pollNight = constrain(in["poll_night"].as<int>(), 30, 7200);
            if (!in["gate_cmd"].isNull()) cfg.gateCmd = constrain(in["gate_cmd"].as<int>(), 0, 2);
            if (!in["cover_inv"].isNull()) cfg.coverInv = in["cover_inv"].as<bool>();
            if (!in["gate_inv"].isNull()) cfg.gateInv = in["gate_inv"].as<bool>();
            if (in["fusion"].is<const char*>()) {
                cfg.fusion = in["fusion"].as<String>();
                cfg.fusion.trim();
                lastFusionMs = 0;
            }
            for (int i = 0; i < NDEV; i++) {
                const char* t = in["tid"][PDEVS[i].id] | (const char*)nullptr;
                if (t) {
                    cfg.tid[i] = t;
                    cfg.tid[i].trim();
                }
            }
            saveCfg();
        }
        nextPollMs = millis();  // odśwież od razu
        server.send(200, "application/json", wifiChanged ? "{\"ok\":true,\"restart\":true}" : "{\"ok\":true}");
        if (wifiChanged) {
            delay(800);
            ESP.restart();
        }
    });

    server.on("/api/scenes", HTTP_GET, [] {
        sceneListMs = 0;
        JsonDocument d;
        d["ok"] = loadScenes();
        d["home"] = homeId;
        d["error"] = sceneErr;
        d["scenes"] = sceneList;
        sendJson(d);
    });
    server.on("/api/local", HTTP_GET, [] {
        JsonDocument d;
        xSemaphoreTake(tl::mtx, portMAX_DELAY);
        for (auto& p : tl::devs) {
            JsonObject o = d["devices"][p.first].to<JsonObject>();
            o["ip"] = p.second.ip;
            o["ver"] = p.second.ver;
            o["age_s"] = (millis() - p.second.seen) / 1000;
        }
        xSemaphoreGive(tl::mtx);
        {
            Lock l(dataMtx);
            for (auto& p : tl::infos) {
                JsonObject o = d["info"][p.first].to<JsonObject>();
                o["key"] = p.second.key.length() == 16;
                o["dps"] = (int)p.second.dp.size();
            }
        }
        for (auto& t : localOnly) d["local_only"].add(t);
        d["last_error"] = tl::lastErr;
        d["scan"] = tl::scanMsg;
        d["scanning"] = (bool)tl::scanning;
        sendJson(d);
    });
    server.on("/api/raw", HTTP_GET, [] {
        JsonDocument d;
        {
            Lock l(dataMtx);
            d["status"] = raw;
            for (auto& p : online) d["online"][p.first] = p.second;
        }
        sendJson(d);
    });

    server.on("/api/refresh", HTTP_POST, [] {
        nextPollMs = millis();
        lastOnlineMs = 0;
        server.send(200, "application/json", "{\"ok\":true}");
    });

    server.on("/api/update", HTTP_GET, [] {
        JsonDocument d;
        d["version"] = FW_VERSION;
        d["asset"] = FW_ASSET;
        d["state"] = updState;
        d["message"] = updMsg;
        d["latest"] = updLatest;
        d["latest_tag"] = updLatestTag;
        d["available"] = updLatest > FW_VERSION;
        d["done"] = updDone;
        d["total"] = updTotal;
        sendJson(d);
    });
    server.on("/api/update/check", HTTP_POST, [] {
        updReq = 1;
        server.send(200, "application/json", "{\"ok\":true}");
    });
    server.on("/api/update/install", HTTP_POST, [] {
        updReq = 2;
        server.send(200, "application/json", "{\"ok\":true}");
    });
    server.on("/api/restart", HTTP_POST, [] {
        server.send(200, "application/json", "{\"ok\":true}");
        delay(500);
        ESP.restart();
    });

    server.onNotFound([] {
        if (apMode) {  // portal konfiguracyjny
            server.sendHeader("Location", "http://192.168.4.1/setup");
            server.send(302);
            return;
        }
        server.send(404, "text/plain", "Nie ma takiej strony");
    });
}

// ------------------------------------------------------------------ start
static void startAP()
{
    apMode = true;
    WiFi.mode(WIFI_AP_STA);
    WiFi.softAP("PanelDomu", "paneldomu");
    Serial.println("Tryb konfiguracji: Wi-Fi PanelDomu / haslo paneldomu, http://192.168.4.1/setup");
}

void setup()
{
    Serial.begin(115200);
    delay(300);
    Serial.printf("\nPanelDomu v%d\n", FW_VERSION);
    dataMtx = xSemaphoreCreateMutex();
    tuyaMtx = xSemaphoreCreateMutex();
    if (!LittleFS.begin(true)) Serial.println("LittleFS: blad");
    loadCfg();
    loadUsage();

    WiFi.persistent(false);
    WiFi.setHostname("paneldomu");
    if (cfg.ssid.length()) {
        WiFi.mode(WIFI_STA);
        WiFi.setAutoReconnect(true);
        WiFi.begin(cfg.ssid.c_str(), cfg.pass.c_str());
        uint32_t t0 = millis();
        while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) delay(250);
    }
    if (WiFi.status() == WL_CONNECTED) {
        Serial.print("Wi-Fi OK, IP: ");
        Serial.println(WiFi.localIP());
    } else {
        startAP();
    }
    configTzTime("CET-1CEST,M3.5.0,M10.5.0/3", "pool.ntp.org", "time.cloudflare.com", "time.google.com");
    MDNS.begin("paneldomu");
    MDNS.addService("http", "tcp", 80);
    routes();
    server.begin();
    tl::begin();
    atv::begin();
    ph::begin();
    md::activeMs = [] { return (uint32_t)lastClientMs; };
    md::begin();
    mq::onStatus = onPushStatus;
    // mało pamięci na kolejne połączenie TLS → chwilowo zamykamy stałe połączenie z kolejką wiadomości
    tlsBeforeConnect = [] {
        // chmura przechowuje wiadomości, więc po wznowieniu nic nie ginie – najwyżej przyjdzie kilka sekund później
        // najpierw sprawdzamy, czy pamięci wystarczy na dwa połączenia naraz
        if (mq::paused()) { mq::pauseFor(15000); return; }
        if (mq::connected && (heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) < 48000 || ESP.getFreeHeap() < 70000)) mq::pauseFor(15000);
    };
    tlsAfterClose = [] { mq::resumeSoon(); };
    mq::begin(cfg.cid, cfg.secret, cfg.host);
    rtc::begin(tuya);
    rtc::apiErr = [] { return lastErr; };
    xTaskCreate(bgTask, "bg", 12288, nullptr, 1, nullptr);
}

void loop()
{
    server.handleClient();
    static uint32_t lastWifi = 0;
    uint32_t now = millis();
    if (now - lastWifi > 10000) {
        lastWifi = now;
        if (apMode && WiFi.status() == WL_CONNECTED && now > 300000) {  // po 5 min zamknij sieć konfiguracyjną
            WiFi.softAPdisconnect(true);
            WiFi.mode(WIFI_STA);
            apMode = false;
        }
        if (!apMode && cfg.ssid.length() && WiFi.status() != WL_CONNECTED) WiFi.reconnect();
    }
    delay(2);
}
