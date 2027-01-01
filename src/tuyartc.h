// Podgląd kamery Tuya przez WebRTC (jak w aplikacji Tuya): płytka utrzymuje połączenie z szyną MQTT Tuya,
// budzi kamerę i przekazuje wiadomości WebRTC (offer/answer/candidate) między przeglądarką a kamerą.
// Obraz płynie bezpośrednio z kamery do przeglądarki (albo przez serwer TURN Tuya).
// Na podstawie otwartych opisów protokołu (tuya/webrtc-demo-go, go2rtc).
// Przygotował Okty.
#pragma once
#include <Arduino.h>
#include <ArduinoJson.h>
#include <esp_random.h>
#include <vector>
#include "tlsclient.h"

namespace rtc {

typedef bool (*ApiFn)(const char* method, const String& path, const String& body, JsonDocument& out);
static ApiFn api = nullptr;
static String (*apiErr)() = nullptr;   // treść ostatniego błędu chmury
static String ae() { return apiErr ? String(" – ") + apiErr() : String(""); }

static SemaphoreHandle_t mtx;       // dostęp do połączenia MQTT
static SemaphoreHandle_t qmtx;      // kolejka wiadomości dla przeglądarki
static Tls* cli = nullptr;
static bool connected = false;
static String err, uid;
static String host, clientId, user, pass, subTopic, pubTopic;
static uint32_t hubExpireMs = 0, lastPingMs = 0, lastUseMs = 0;
static uint16_t pktId = 1;
static bool unsupported = false;
static uint32_t wakeSentMs = 0, wakeAckMs = 0, lpMsgMs = 0;
static String lpLast, lpSub;   // ostatnia wiadomość o stanie uśpienia kamery   // kamera nie obsługuje WebRTC w chmurze

// konfiguracja WebRTC urządzenia (z chmury)
struct Cam {
    String id, auth, motoId, localKey, ices;   // ices – JSON tablicy serwerów ICE
    bool lowPower = false, hevc = false;
    uint32_t fetchedMs = 0;
};
static Cam cam;

// bieżąca sesja
static String sid;
static std::vector<String> queue;   // JSON-y dla przeglądarki

// ---------------------------------------------------------------- MQTT 3.1.1 (minimalny)
static void remLen(std::vector<uint8_t>& b, size_t n) { do { uint8_t c = n % 128; n /= 128; if (n) c |= 0x80; b.push_back(c); } while (n); }
static void str16(std::vector<uint8_t>& b, const String& s) { b.push_back(s.length() >> 8); b.push_back(s.length() & 0xFF); b.insert(b.end(), s.c_str(), s.c_str() + s.length()); }

static bool sendPkt(uint8_t hdr, const std::vector<uint8_t>& body)
{
    std::vector<uint8_t> p;
    p.push_back(hdr);
    remLen(p, body.size());
    p.insert(p.end(), body.begin(), body.end());
    return cli && cli->write(p.data(), p.size());
}

static bool publish(const String& topic, const uint8_t* d, size_t n)
{
    std::vector<uint8_t> b;
    str16(b, topic);
    uint16_t id = pktId++;
    if (!pktId) pktId = 1;
    b.push_back(id >> 8);
    b.push_back(id & 0xFF);
    b.insert(b.end(), d, d + n);
    xSemaphoreTake(mtx, portMAX_DELAY);
    bool ok = connected && sendPkt(0x32, b);   // QoS 1
    xSemaphoreGive(mtx);
    return ok;
}

// odczyt jednego pakietu (wywoływany z zadania MQTT pod mutexem)
static bool readPkt(uint8_t& hdr, std::vector<uint8_t>& body, uint32_t firstTmo)
{
    if (!cli->read(&hdr, 1, firstTmo)) return false;
    size_t len = 0, mul = 1;
    for (int i = 0; i < 4; i++) {
        uint8_t c;
        if (!cli->read(&c, 1, 3000)) return false;
        len += (c & 0x7F) * mul;
        mul *= 128;
        if (!(c & 0x80)) break;
    }
    if (len > 16384) return false;
    body.resize(len);
    return len == 0 || cli->read(body.data(), len, 5000);
}

static void onMessage(const String& topic, const uint8_t* d, size_t n)
{
    JsonDocument j;
    if (deserializeJson(j, (const char*)d, n)) return;
    if (topic.startsWith("smart/decrypt/in/")) {   // stan kamery o niskim poborze (dps 149 = gotowa)
        lpMsgMs = millis();
        String dps;
        serializeJson(j["data"]["dps"], dps);
        lpLast = dps.substring(0, 160);
        JsonVariant r = j["data"]["dps"]["149"];
        if (!r.isNull() && r.as<bool>()) wakeAckMs = millis();
        return;
    }
    JsonObject h = j["data"]["header"];
    if (!sid.length() || String((const char*)(h["sessionid"] | "")) != sid) return;
    String type = h["type"] | "";
    JsonObject m = j["data"]["msg"];
    JsonDocument o;
    o["t"] = type;
    if (type == "answer") o["sdp"] = m["sdp"] | "";
    else if (type == "candidate") {
        String c = m["candidate"] | "";
        if (c.startsWith("a=")) c = c.substring(2);
        c.trim();
        o["c"] = c;
    } else if (type != "disconnect") return;
    String s;
    serializeJson(o, s);
    xSemaphoreTake(qmtx, portMAX_DELAY);
    queue.push_back(s);
    xSemaphoreGive(qmtx);
}

// ---------------------------------------------------------------- konfiguracja z chmury
static bool loadUid(const String& devId)
{
    if (uid.length()) return true;
    JsonDocument d;
    if (!api("GET", "/v1.0/devices/" + devId, "", d)) { err = "uid: brak odpowiedzi chmury" + ae(); return false; }
    uid = (const char*)(d["result"]["uid"] | "");
    if (!cam.localKey.length()) cam.localKey = (const char*)(d["result"]["local_key"] | "");
    return uid.length() > 0;
}

static bool loadHub()
{
    JsonDocument rq, d;
    char u[37];
    snprintf(u, sizeof(u), "%08lx-%04lx-4%03lx-a%03lx-%08lx%04lx", (unsigned long)esp_random(), (unsigned long)(esp_random() & 0xFFFF), (unsigned long)(esp_random() & 0xFFF),
             (unsigned long)(esp_random() & 0xFFF), (unsigned long)esp_random(), (unsigned long)(esp_random() & 0xFFFF));
    rq["uid"] = uid;
    rq["unique_id"] = u;
    rq["link_type"] = "mqtt";
    rq["topics"] = "ipc";
    String b;
    serializeJson(rq, b);
    if (!api("POST", "/v2.0/open-iot-hub/access/config", b, d)) { err = "konfiguracja MQTT: odmowa chmury" + ae(); return false; }
    JsonObject r = d["result"];
    String url = r["url"] | "";
    clientId = (const char*)(r["client_id"] | "");
    user = (const char*)(r["username"] | "");
    pass = (const char*)(r["password"] | "");
    pubTopic = (const char*)(r["sink_topic"]["ipc"] | "");
    subTopic = (const char*)(r["source_topic"]["ipc"] | "");
    int exp = r["expire_time"] | 7200;
    hubExpireMs = millis() + (uint32_t)max(300, exp - 120) * 1000UL;
    int p = url.indexOf("://");
    if (p >= 0) url = url.substring(p + 3);
    host = url;
    if (!host.length() || !subTopic.length()) { err = "konfiguracja MQTT: niepełna odpowiedź"; return false; }
    return true;
}

static bool loadCam(const String& devId)
{
    if (cam.id == devId && millis() - cam.fetchedMs < 600000 && cam.auth.length()) return true;
    JsonDocument d;
    if (!api("GET", "/v1.0/users/" + uid + "/devices/" + devId + "/webrtc-configs", "", d)) {
        err = "konfiguracja WebRTC: odmowa chmury" + ae();
        if (err.indexOf("115029") >= 0) { unsupported = true; err = "kamera nie obsługuje WebRTC – podgląd przez HLS"; }
        return false;
    }
    JsonObject r = d["result"];
    if (!(r["supports_webrtc"] | true)) { err = "kamera nie obsługuje WebRTC"; return false; }
    cam.id = devId;
    cam.auth = (const char*)(r["auth"] | "");
    cam.motoId = (const char*)(r["moto_id"] | "");
    const char* lk = r["local_key"] | "";
    if (*lk) cam.localKey = lk;
    String ices;
    serializeJson(r["p2p_config"]["ices"], ices);
    cam.ices = ices;
    JsonDocument sk;
    if (!deserializeJson(sk, (const char*)(r["skill"] | "{}"))) {
        cam.lowPower = (sk["lowPower"] | 0) > 0;
        cam.hevc = false;
        for (JsonObject v : sk["videos"].as<JsonArray>()) if ((v["streamType"] | 0) == 2 && (v["codecType"] | 0) == 4) cam.hevc = true;
    }
    cam.fetchedMs = millis();
    return cam.auth.length() > 0;
}

// ---------------------------------------------------------------- połączenie MQTT
static bool mqttConnect()
{
    if (!cli) cli = new Tls();
    String h = host;
    uint16_t port = 8883;
    int c = h.lastIndexOf(':');
    if (c > 0) { port = h.substring(c + 1).toInt(); h = h.substring(0, c); }
    if (!cli->connect(h, port)) { err = "MQTT TLS: " + cli->err; return false; }
    std::vector<uint8_t> b;
    str16(b, "MQTT");
    b.push_back(4);
    b.push_back(0xC2);    // użytkownik, hasło, czysta sesja
    b.push_back(0);
    b.push_back(60);      // keep-alive 60 s
    str16(b, clientId);
    str16(b, user);
    str16(b, pass);
    if (!sendPkt(0x10, b)) { err = "MQTT: wysyłka CONNECT"; cli->stop(); return false; }
    uint8_t hdr;
    std::vector<uint8_t> r;
    if (!readPkt(hdr, r, 8000) || hdr != 0x20 || r.size() < 2 || r[1] != 0) { err = "MQTT: odmowa logowania (" + String(r.size() > 1 ? r[1] : -1) + ")"; cli->stop(); return false; }
    std::vector<uint8_t> s;
    s.push_back(0); s.push_back(1);
    str16(s, subTopic);
    s.push_back(1);
    if (!sendPkt(0x82, s)) { err = "MQTT: subskrypcja"; cli->stop(); return false; }
    connected = true;
    lpSub = "";
    lastPingMs = millis();
    err = "";
    return true;
}

static void mqttTask(void*)
{
    for (;;) {
        if (!connected) { vTaskDelay(pdMS_TO_TICKS(500)); continue; }
        if (millis() > hubExpireMs) {   // hasło wygasa – nowe logowanie przy następnym użyciu
            xSemaphoreTake(mtx, portMAX_DELAY);
            connected = false;
            cli->stop();
            xSemaphoreGive(mtx);
            continue;
        }
        xSemaphoreTake(mtx, portMAX_DELAY);
        uint8_t hdr;
        std::vector<uint8_t> body;
        bool got = readPkt(hdr, body, 40);
        if (!got && !cli->up) { connected = false; err = "MQTT: rozłączono"; }
        if (connected && millis() - lastPingMs > 45000) { sendPkt(0xC0, {}); lastPingMs = millis(); }
        xSemaphoreGive(mtx);
        if (got && (hdr & 0xF0) == 0x30 && body.size() >= 2) {
            size_t tl = (body[0] << 8) | body[1];
            if (2 + tl <= body.size()) {
                String topic((const char*)&body[2], tl);
                size_t off = 2 + tl;
                uint8_t qos = (hdr >> 1) & 3;
                if (qos && off + 2 <= body.size()) {
                    std::vector<uint8_t> ack = {body[off], body[off + 1]};
                    xSemaphoreTake(mtx, portMAX_DELAY);
                    sendPkt(0x40, ack);
                    xSemaphoreGive(mtx);
                    off += 2;
                }
                if (off <= body.size()) onMessage(topic, body.data() + off, body.size() - off);
            }
        }
        vTaskDelay(pdMS_TO_TICKS(got ? 1 : 15));
    }
}

static void begin(ApiFn f)
{
    api = f;
    mtx = xSemaphoreCreateMutex();
    qmtx = xSemaphoreCreateMutex();
    xTaskCreate(mqttTask, "tuyamqtt", 8192, nullptr, 1, nullptr);
}

static bool ensure(const String& devId)
{
    lastUseMs = millis();
    if (!loadUid(devId)) return false;
    if (!connected) {
        if (!loadHub()) return false;
        xSemaphoreTake(mtx, portMAX_DELAY);
        bool ok = mqttConnect();
        xSemaphoreGive(mtx);
        if (!ok) return false;
    }
    return loadCam(devId);
}

static uint32_t crc32(const uint8_t* d, size_t n)
{
    uint32_t c = 0xFFFFFFFF;
    for (size_t i = 0; i < n; i++) { c ^= d[i]; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320 & (0 - (c & 1))); }
    return ~c;
}

// szybkie budzenie kamery na baterii (jak aplikacja Tuya)
static bool wake(const String& devId)
{
    if (!connected || !cam.localKey.length()) return false;
    uint32_t c = crc32((const uint8_t*)cam.localKey.c_str(), cam.localKey.length());
    uint8_t p[4] = {(uint8_t)(c >> 24), (uint8_t)(c >> 16), (uint8_t)(c >> 8), (uint8_t)c};
    if (lpSub != devId) {   // subskrypcja potwierdzeń wybudzenia
        std::vector<uint8_t> s;
        s.push_back(0); s.push_back(2);
        str16(s, "smart/decrypt/in/" + devId);
        s.push_back(1);
        xSemaphoreTake(mtx, portMAX_DELAY);
        if (connected && sendPkt(0x82, s)) lpSub = devId;
        xSemaphoreGive(mtx);
    }
    wakeSentMs = millis();
    return publish("m/w/" + devId, p, 4);
}

static bool sendFrame(const String& type, JsonDocument& msg)
{
    JsonDocument m;
    m["protocol"] = 302;
    m["pv"] = "2.2";
    m["t"] = (uint32_t)time(nullptr);
    JsonObject h = m["data"]["header"].to<JsonObject>();
    h["type"] = type;
    int a = subTopic.lastIndexOf('/');
    h["from"] = a >= 0 ? subTopic.substring(a + 1) : uid;
    h["to"] = cam.id;
    h["sub_dev_id"] = "";
    h["sessionid"] = sid;
    h["moto_id"] = cam.motoId;
    h["tid"] = "";
    m["data"]["msg"] = msg;
    String s;
    serializeJson(m, s);
    String t = pubTopic;
    t.replace("moto_id", cam.motoId);
    t.replace("{device_id}", cam.id);
    return publish(t, (const uint8_t*)s.c_str(), s.length());
}

// ---------------------------------------------------------------- API dla przeglądarki
static bool start(const String& devId, JsonDocument& out)
{
    if (unsupported) { err = "kamera nie obsługuje WebRTC – podgląd przez HLS"; out["unsupported"] = true; return false; }
    if (!ensure(devId)) { if (unsupported) out["unsupported"] = true; return false; }
    if (cam.hevc) { err = "kamera nadaje w H.265 – przeglądarka tego nie odtworzy"; return false; }
    if (cam.lowPower) wake(devId);
    char s[9];
    snprintf(s, sizeof(s), "%08lx", (unsigned long)esp_random());
    sid = s;
    xSemaphoreTake(qmtx, portMAX_DELAY);
    queue.clear();
    xSemaphoreGive(qmtx);
    out["sid"] = sid;
    JsonDocument ic;
    deserializeJson(ic, cam.ices);
    out["ices"] = ic;
    return true;
}

static bool offer(const String& s, const String& sdp)
{
    if (s != sid) { err = "nieaktualna sesja"; return false; }
    JsonDocument m;
    m["mode"] = "webrtc";
    m["sdp"] = sdp;
    m["stream_type"] = 0;   // główny strumień (HD)
    m["auth"] = cam.auth;
    m["datachannel_enable"] = false;
    JsonDocument ic;
    deserializeJson(ic, cam.ices);
    m["token"] = ic;
    if (!sendFrame("offer", m)) { err = "MQTT: wysyłka offer"; return false; }
    return true;
}

static bool candidate(const String& s, const String& c)
{
    if (s != sid) return false;
    JsonDocument m;
    m["mode"] = "webrtc";
    m["candidate"] = c;
    return sendFrame("candidate", m);
}

static void poll(const String& s, JsonDocument& out)
{
    JsonArray a = out["m"].to<JsonArray>();
    if (s != sid) return;
    xSemaphoreTake(qmtx, portMAX_DELAY);
    for (auto& q : queue) { JsonDocument e; deserializeJson(e, q); a.add(e); }
    queue.clear();
    xSemaphoreGive(qmtx);
}

static void stop(const String& s)
{
    if (s != sid) return;
    JsonDocument m;
    m["mode"] = "webrtc";
    sendFrame("disconnect", m);
    sid = "";
}

}  // namespace rtc
