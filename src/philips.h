// Telewizory Philips z Android TV – sterowanie przez JointSpace API v6 (HTTPS 1926, uwierzytelnianie Digest).
// Parowanie kodem PIN z ekranu TV. Podaje też bieżący kanał telewizji.
// Przygotował Okty.
#pragma once
#include <Arduino.h>
#include <ArduinoJson.h>
#include <LittleFS.h>
#include <mbedtls/md.h>
#include <mbedtls/base64.h>
#include "tlsclient.h"

namespace ph {

static String ip = "192.168.0.38";
static String devId, authKey, pairTs, err;
static bool paired = false;
static int power = -1, vol = -1, volMax = 0;
static bool muted = false;
static String channel, app;
static String dRealm, dNonce;   // zapamiętane wyzwanie Digest
static uint32_t nc = 0;

static String hexOf(const uint8_t* d, size_t n) { static const char* h = "0123456789abcdef"; String s; for (size_t i = 0; i < n; i++) { s += h[d[i] >> 4]; s += h[d[i] & 15]; } return s; }
static String md5(const String& s)
{
    uint8_t o[16];
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_MD5), (const uint8_t*)s.c_str(), s.length(), o);
    return hexOf(o, 16);
}

static void save()
{
    JsonDocument d;
    d["ip"] = ip; d["id"] = devId; d["key"] = authKey; d["paired"] = paired;
    File f = LittleFS.open("/ph.json", "w");
    serializeJson(d, f);
    f.close();
}
static void begin()
{
    File f = LittleFS.open("/ph.json", "r");
    if (f) {
        JsonDocument d;
        if (!deserializeJson(d, f)) { ip = d["ip"] | ip.c_str(); devId = (const char*)(d["id"] | ""); authKey = (const char*)(d["key"] | ""); paired = d["paired"] | false; }
        f.close();
    }
}

static String hdrVal(const String& h, const char* k)
{
    String key = String(k) + "=\"";
    int a = h.indexOf(key);
    if (a < 0) return "";
    a += key.length();
    int b = h.indexOf('"', a);
    return b > a ? h.substring(a, b) : "";
}

// jedno zapytanie HTTPS; przy 401 odpowiada na wyzwanie Digest i powtarza
static bool req(const char* method, const String& path, const String& body, int& status, String& resp, bool auth = true)
{
    for (int attempt = 0; attempt < 2; attempt++) {
        Tls c;
        if (!c.connect(ip, 1926)) { err = c.err == "TCP" ? "telewizor Philips nie odpowiada (wyłączony?)" : "Philips: " + c.err; return false; }
        String rq = String(method) + " " + path + " HTTP/1.1\r\nHost: " + ip + ":1926\r\nConnection: close\r\nContent-Type: application/json\r\n";
        if (auth && dNonce.length() && devId.length()) {
            nc++;
            char ncs[9]; snprintf(ncs, sizeof(ncs), "%08lx", (unsigned long)nc);
            String cn = String((uint32_t)esp_random(), HEX);
            String ha1 = md5(devId + ":" + dRealm + ":" + authKey), ha2 = md5(String(method) + ":" + path);
            String r = md5(ha1 + ":" + dNonce + ":" + ncs + ":" + cn + ":auth:" + ha2);
            rq += "Authorization: Digest username=\"" + devId + "\", realm=\"" + dRealm + "\", nonce=\"" + dNonce + "\", uri=\"" + path +
                  "\", qop=auth, nc=" + ncs + ", cnonce=\"" + cn + "\", response=\"" + r + "\"\r\n";
        }
        rq += "Content-Length: " + String(body.length()) + "\r\n\r\n" + body;
        if (!c.write((const uint8_t*)rq.c_str(), rq.length())) { err = "Philips: wysyłka"; return false; }
        String all;
        uint8_t buf[512];
        uint32_t t0 = millis();
        while (millis() - t0 < 6000 && all.length() < 16000) {
            int n = c.readSome(buf, sizeof(buf), 800);
            if (n < 0) break;
            if (n == 0) { if (all.indexOf("\r\n\r\n") > 0) { int cl = all.indexOf("Content-Length:"); if (cl < 0 || (int)all.length() >= all.indexOf("\r\n\r\n") + 4 + all.substring(cl + 15, all.indexOf("\r\n", cl)).toInt()) break; } continue; }
            all.concat((const char*)buf, n);
        }
        c.stop();
        int sp = all.indexOf(' ');
        status = sp > 0 ? all.substring(sp + 1, sp + 4).toInt() : 0;
        int he = all.indexOf("\r\n\r\n");
        String head = he > 0 ? all.substring(0, he) : all;
        resp = he > 0 ? all.substring(he + 4) : "";
        if (head.indexOf("Transfer-Encoding: chunked") > 0) {   // proste złożenie odpowiedzi w kawałkach
            String out, r = resp;
            while (r.length()) { int e = r.indexOf("\r\n"); if (e < 0) break; long n = strtol(r.substring(0, e).c_str(), nullptr, 16); if (n <= 0) break; out += r.substring(e + 2, e + 2 + n); r = r.substring(e + 2 + n + 2); }
            resp = out;
        }
        if (status == 401 && auth && attempt == 0) {
            int w = head.indexOf("WWW-Authenticate:");
            if (w < 0) w = head.indexOf("www-authenticate:");
            String wa = w >= 0 ? head.substring(w, head.indexOf("\r\n", w) < 0 ? head.length() : head.indexOf("\r\n", w)) : "";
            dRealm = hdrVal(wa, "realm");
            dNonce = hdrVal(wa, "nonce");
            nc = 0;
            continue;
        }
        if (status == 0) { err = "Philips: brak odpowiedzi"; return false; }
        return true;
    }
    err = "Philips: odmowa dostępu (sparuj ponownie)";
    return false;
}

static String deviceJson()
{
    return "{\"device_name\":\"PanelDomu\",\"device_os\":\"Android\",\"app_name\":\"PanelDomu\",\"type\":\"native\",\"app_id\":\"app.paneldomu\",\"id\":\"" + devId + "\"}";
}

static bool pairStart()
{
    const char* al = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    devId = "";
    for (int i = 0; i < 16; i++) devId += al[esp_random() % 62];
    int st; String r;
    String body = "{\"scope\":[\"read\",\"write\",\"control\"],\"device\":" + deviceJson() + "}";
    if (!req("POST", "/6/pair/request", body, st, r, false)) return false;
    JsonDocument d;
    if (st != 200 || deserializeJson(d, r) || !(d["auth_key"].is<const char*>())) { err = "Philips: odmowa parowania (" + String(st) + ")"; return false; }
    authKey = (const char*)d["auth_key"];
    pairTs = d["timestamp"].is<const char*>() ? String((const char*)d["timestamp"]) : String((long long)(d["timestamp"] | 0LL));
    dNonce = ""; paired = false;
    err = "";
    return true;   // TV pokazuje PIN
}

static bool pairCode(String pin)
{
    pin.trim();
    if (!authKey.length()) { err = "najpierw kliknij Sparuj"; return false; }
    // podpis: base64(hex(HMAC-SHA1(klucz, timestamp + pin)))
    static const char* sk = "ZmVay1EQVFOaZhwQ4Kv81ypLAZNczV9sG4KkseXWn1NEk6cXmPKO/MCa9sryslvLCFMnNe4Z4CPXzToowvhHvA==";
    uint8_t key[80]; size_t kl = 0;
    mbedtls_base64_decode(key, sizeof(key), &kl, (const uint8_t*)sk, strlen(sk));
    String msg = pairTs + pin;
    uint8_t h[20];
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), key, kl, (const uint8_t*)msg.c_str(), msg.length(), h);
    String hx = hexOf(h, 20);
    uint8_t b64[64]; size_t bl = 0;
    mbedtls_base64_encode(b64, sizeof(b64), &bl, (const uint8_t*)hx.c_str(), hx.length());
    String sig((const char*)b64, bl);
    String body = "{\"auth\":{\"auth_AppId\":\"1\",\"pin\":\"" + pin + "\",\"auth_timestamp\":\"" + pairTs + "\",\"auth_signature\":\"" + sig + "\"},\"device\":" + deviceJson() + "}";
    int st; String r;
    if (!req("POST", "/6/pair/grant", body, st, r)) return false;
    if (st != 200) { err = "Philips: zły PIN albo parowanie wygasło (" + String(st) + ")"; return false; }
    paired = true;
    save();
    err = "";
    return true;
}

static bool key(const String& k)
{
    int st; String r;
    if (!req("POST", "/6/input/key", "{\"key\":\"" + k + "\"}", st, r)) return false;
    if (st != 200) { err = "Philips: polecenie odrzucone (" + String(st) + ")"; return false; }
    return true;
}

static bool launch(const String& intentJson)
{
    int st; String r;
    if (!req("POST", "/6/activities/launch", intentJson, st, r)) return false;
    return st == 200;
}

static void status()
{
    int st; String r;
    JsonDocument d;
    if (!req("GET", "/6/powerstate", "", st, r)) { power = 0; return; }
    if (st == 200 && !deserializeJson(d, r)) power = String((const char*)(d["powerstate"] | "")) == "On" ? 1 : 0;
    if (power != 1) return;
    if (req("GET", "/6/audio/volume", "", st, r) && st == 200 && !deserializeJson(d, r)) { vol = d["current"] | -1; volMax = d["max"] | 0; muted = d["muted"] | false; }
    channel = "";
    if (req("GET", "/6/activities/tv", "", st, r) && st == 200 && !deserializeJson(d, r)) {
        String n = d["channel"]["name"] | "";
        String p = d["channel"]["preset"] | "";
        if (n.length()) channel = (p.length() ? p + ". " : "") + n;
    }
    app = "";
    if (req("GET", "/6/activities/current", "", st, r) && st == 200 && !deserializeJson(d, r)) app = (const char*)(d["component"]["packageName"] | "");
    err = "";
}

}  // namespace ph
