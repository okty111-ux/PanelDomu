// Pilot sieciowy Google TV / Android TV (protokół „Android TV Remote v2”, porty 6466/6467).
// Parowanie kodem z ekranu telewizora, potem polecenia klawiszy i uruchamianie aplikacji.
// Klucz i certyfikat pilota generowane raz na płytce i trzymane w LittleFS.
// Przygotował Okty.
#pragma once
#include <Arduino.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/error.h>
#include <LittleFS.h>
#include <ArduinoJson.h>
#include <esp_task_wdt.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/x509_csr.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/sha256.h>

namespace atv {

static String ip = "192.168.0.177";
static bool paired = false;
static int power = -1;            // -1 nieznany, 0 wyłączony, 1 włączony
static String err;
static String keyPem, crtPem;
static volatile bool genBusy = false;
static uint32_t pairMs = 0;

typedef std::vector<uint8_t> B;

// Własny klient TLS na mbedtls: WiFiClientSecure z Arduino nie wysyła certyfikatu klienta
// przy wyłączonej weryfikacji serwera, a telewizor wymaga certyfikatu pilota.
struct Tls {
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ctr_drbg_context rng;
    mbedtls_entropy_context ent;
    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
    bool up = false, inited = false;
    String err;
    Tls() {}
    ~Tls() { stop(); }
    void init()
    {
        mbedtls_net_init(&net); mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
        mbedtls_ctr_drbg_init(&rng); mbedtls_entropy_init(&ent); mbedtls_x509_crt_init(&crt); mbedtls_pk_init(&key);
        inited = true;
    }
    static String estr(int r) { char b[100]; mbedtls_strerror(r, b, sizeof(b)); return String(b) + " (" + String(r) + ")"; }
    bool connect(const String& host, uint16_t port, const String& crtPem, const String& keyPem)
    {
        stop();
        init();
        int r;
        if ((r = mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &ent, (const uint8_t*)"atv", 3))) { err = estr(r); return false; }
        if ((r = mbedtls_x509_crt_parse(&crt, (const uint8_t*)crtPem.c_str(), crtPem.length() + 1))) { err = "certyfikat pilota: " + estr(r); return false; }
        if ((r = mbedtls_pk_parse_key(&key, (const uint8_t*)keyPem.c_str(), keyPem.length() + 1, nullptr, 0))) { err = "klucz pilota: " + estr(r); return false; }
        if ((r = mbedtls_net_connect(&net, host.c_str(), String(port).c_str(), MBEDTLS_NET_PROTO_TCP))) { err = "TCP"; return false; }
        mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);   // telewizor ma certyfikat samopodpisany
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &rng);
        mbedtls_ssl_conf_own_cert(&conf, &crt, &key);
        mbedtls_ssl_conf_read_timeout(&conf, 5000);
        if ((r = mbedtls_ssl_setup(&ssl, &conf))) { err = estr(r); return false; }
        mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, nullptr, mbedtls_net_recv_timeout);
        uint32_t t0 = millis();
        while ((r = mbedtls_ssl_handshake(&ssl)) != 0) {
            if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) { err = "TLS: " + estr(r); return false; }
            if (millis() - t0 > 15000) { err = "TLS: przekroczony czas"; return false; }
            delay(2);
        }
        up = true;
        return true;
    }
    bool write(const uint8_t* d, size_t n)
    {
        size_t o = 0;
        while (o < n) {
            int r = mbedtls_ssl_write(&ssl, d + o, n - o);
            if (r > 0) o += r;
            else if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) { up = false; return false; }
        }
        return true;
    }
    // odczyt dokładnie n bajtów w zadanym czasie
    bool read(uint8_t* d, size_t n, uint32_t tmo)
    {
        mbedtls_ssl_conf_read_timeout(&conf, tmo ? tmo : 1);
        uint32_t t0 = millis();
        size_t o = 0;
        while (o < n) {
            int r = mbedtls_ssl_read(&ssl, d + o, n - o);
            if (r > 0) { o += r; continue; }
            if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) { if (millis() - t0 > tmo) return false; continue; }
            if (r == MBEDTLS_ERR_SSL_TIMEOUT) return false;
            up = false;
            return false;
        }
        return true;
    }
    const mbedtls_x509_crt* peer() { return mbedtls_ssl_get_peer_cert(&ssl); }
    void stop()
    {
        if (!inited) return;
        if (up) mbedtls_ssl_close_notify(&ssl);
        up = false;
        mbedtls_net_free(&net); mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
        mbedtls_ctr_drbg_free(&rng); mbedtls_entropy_free(&ent); mbedtls_x509_crt_free(&crt); mbedtls_pk_free(&key);
        inited = false;
    }
};
static Tls* pairCli = nullptr;

// ---------------------------------------------------------------- protobuf (ręcznie, tylko potrzebne pola)
static void varint(B& b, uint64_t v) { while (v >= 0x80) { b.push_back((v & 0x7F) | 0x80); v >>= 7; } b.push_back(v); }
static void fVar(B& b, int f, uint64_t v) { varint(b, (uint64_t)f << 3); varint(b, v); }
static void fBytes(B& b, int f, const uint8_t* d, size_t n) { varint(b, ((uint64_t)f << 3) | 2); varint(b, n); b.insert(b.end(), d, d + n); }
static void fStr(B& b, int f, const String& s) { fBytes(b, f, (const uint8_t*)s.c_str(), s.length()); }
static void fMsg(B& b, int f, const B& m) { fBytes(b, f, m.data(), m.size()); }

struct Field { int num; int type; uint64_t v; const uint8_t* p; size_t n; };
static bool parse(const uint8_t* d, size_t n, std::vector<Field>& out)
{
    size_t i = 0;
    auto rv = [&](uint64_t& v) { v = 0; int sh = 0; while (i < n) { uint8_t c = d[i++]; v |= (uint64_t)(c & 0x7F) << sh; if (!(c & 0x80)) return true; sh += 7; } return false; };
    while (i < n) {
        uint64_t k;
        if (!rv(k)) return false;
        Field f{(int)(k >> 3), (int)(k & 7), 0, nullptr, 0};
        if (f.type == 0) { if (!rv(f.v)) return false; }
        else if (f.type == 2) { uint64_t l; if (!rv(l) || i + l > n) return false; f.p = d + i; f.n = l; i += l; }
        else if (f.type == 5) { i += 4; }
        else if (f.type == 1) { i += 8; }
        else return false;
        out.push_back(f);
    }
    return true;
}
static const Field* get(const std::vector<Field>& fs, int num) { for (auto& f : fs) if (f.num == num) return &f; return nullptr; }

static bool sendMsg(Tls& c, const B& m)
{
    B o;
    varint(o, m.size());
    o.insert(o.end(), m.begin(), m.end());
    return c.write(o.data(), o.size());
}
static bool readMsg(Tls& c, B& m, uint32_t tmo)
{
    uint32_t t0 = millis();
    uint64_t len = 0;
    int sh = 0;
    for (;;) {
        uint8_t b;
        uint32_t el = millis() - t0;
        if (el >= tmo || !c.read(&b, 1, tmo - el)) return false;
        len |= (uint64_t)(b & 0x7F) << sh;
        if (!(b & 0x80)) break;
        sh += 7;
        if (sh > 28) return false;
    }
    if (len > 4096) return false;
    m.resize(len);
    return len == 0 || c.read(m.data(), len, 3000);
}

// ---------------------------------------------------------------- klucz i certyfikat pilota
static bool loadKeys()
{
    File k = LittleFS.open("/tv_key2.pem", "r"), c = LittleFS.open("/tv_crt2.pem", "r");
    if (!k || !c) return false;
    keyPem = k.readString();
    crtPem = c.readString();
    return keyPem.length() > 100 && crtPem.length() > 100;
}

static void genTask(void*)
{
    // generowanie RSA 2048 trwa na ESP32-C3 kilkanaście–kilkadziesiąt sekund – bez nadzoru watchdoga na ten czas
    TaskHandle_t idle = xTaskGetIdleTaskHandle();
    esp_task_wdt_delete(idle);
    mbedtls_pk_context key;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context rng;
    mbedtls_x509write_cert crt;
    mbedtls_mpi ser;
    mbedtls_pk_init(&key);
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&rng);
    mbedtls_x509write_crt_init(&crt);
    mbedtls_mpi_init(&ser);
    static uint8_t buf[4096];
    bool ok = false;
    do {
        if (mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &ent, (const uint8_t*)"paneldomu", 9)) break;
        if (mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA))) break;
        if (mbedtls_rsa_gen_key(mbedtls_pk_rsa(key), mbedtls_ctr_drbg_random, &rng, 2048, 65537)) break;
        mbedtls_x509write_crt_set_subject_key(&crt, &key);
        mbedtls_x509write_crt_set_issuer_key(&crt, &key);
        if (mbedtls_x509write_crt_set_subject_name(&crt, "CN=atvremote,O=PanelDomu")) break;
        if (mbedtls_x509write_crt_set_issuer_name(&crt, "CN=atvremote,O=PanelDomu")) break;
        mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
        mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
        mbedtls_mpi_lset(&ser, (int)(esp_random() & 0x7FFFFFFF) | 1);
        if (mbedtls_x509write_crt_set_serial(&crt, &ser)) break;
        if (mbedtls_x509write_crt_set_validity(&crt, "20240101000000", "20491231235959")) break;
        // certyfikat v3 musi mieć co najmniej jedno rozszerzenie (puste pole rozszerzeń telewizor odrzuca)
        if (mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1)) break;
        if (mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE | MBEDTLS_X509_KU_KEY_ENCIPHERMENT)) break;
        if (mbedtls_x509write_crt_set_subject_key_identifier(&crt)) break;
        memset(buf, 0, sizeof(buf));
        if (mbedtls_x509write_crt_pem(&crt, buf, sizeof(buf), mbedtls_ctr_drbg_random, &rng)) break;
        File c = LittleFS.open("/tv_crt2.pem", "w");
        c.print((const char*)buf);
        c.close();
        memset(buf, 0, sizeof(buf));
        if (mbedtls_pk_write_key_pem(&key, buf, sizeof(buf))) break;
        File k = LittleFS.open("/tv_key2.pem", "w");
        k.print((const char*)buf);
        k.close();
        ok = loadKeys();
    } while (0);
    mbedtls_mpi_free(&ser);
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&key);
    mbedtls_ctr_drbg_free(&rng);
    mbedtls_entropy_free(&ent);
    esp_task_wdt_add(idle);
    err = ok ? "" : "nie udało się wygenerować klucza pilota";
    genBusy = false;
    vTaskDelete(nullptr);
}

static bool ensureKeys()
{
    if (keyPem.length() && crtPem.length()) return true;
    if (loadKeys()) return true;
    if (!genBusy) {
        genBusy = true;
        err = "przygotowuję klucz pilota (pierwszy raz, ok. 1 min)…";
        xTaskCreate(genTask, "tvkey", 8192, nullptr, 0, nullptr);
    }
    return false;
}

static void saveState()
{
    JsonDocument d;
    d["ip"] = ip;
    d["paired"] = paired;
    File f = LittleFS.open("/tv.json", "w");
    serializeJson(d, f);
    f.close();
}
static void begin()
{
    File f = LittleFS.open("/tv.json", "r");
    if (f) {
        JsonDocument d;
        if (!deserializeJson(d, f)) { ip = d["ip"] | ip.c_str(); paired = d["paired"] | false; }
        f.close();
    }
    loadKeys();
}

static bool connectTls(Tls& c, uint16_t port)
{
    if (c.connect(ip, port, crtPem, keyPem)) return true;
    if (c.err == "TCP") err = "telewizor " + ip + " nie odpowiada na porcie " + String(port) + " (wyłączony, uśpiony albo inny adres IP?)";
    else err = "połączenie z telewizorem: " + c.err;
    return false;
}

// ---------------------------------------------------------------- parowanie (port 6467)
static B outer() { B m; fVar(m, 1, 2); fVar(m, 2, 200); return m; }

static bool expectOk(Tls& c, int field)
{
    B r;
    if (!readMsg(c, r, 8000)) { err = "telewizor nie odpowiada podczas parowania"; return false; }
    std::vector<Field> fs;
    parse(r.data(), r.size(), fs);
    const Field* st = get(fs, 2);
    if (st && st->v != 200) { err = "telewizor odrzucił parowanie (kod " + String((int)st->v) + ")"; return false; }
    if (field && !get(fs, field)) { err = "nieoczekiwana odpowiedź telewizora"; return false; }
    return true;
}

static bool pairStart()
{
    if (!ensureKeys()) return false;
    if (pairCli) { pairCli->stop(); delete pairCli; pairCli = nullptr; }
    pairCli = new Tls();
    Tls& c = *pairCli;
    if (!connectTls(c, 6467)) return false;
    B m = outer(), pr;
    fStr(pr, 1, "atvremote");
    fStr(pr, 2, "PanelDomu");
    fMsg(m, 10, pr);
    if (!sendMsg(c, m) || !expectOk(c, 11)) return false;
    B enc; fVar(enc, 1, 3); fVar(enc, 2, 6);          // HEXADECIMAL, 6 znaków
    B op; fMsg(op, 1, enc); fVar(op, 3, 1);           // rola: wejście
    m = outer(); fMsg(m, 20, op);
    if (!sendMsg(c, m) || !expectOk(c, 20)) return false;
    B cf; fMsg(cf, 1, enc); fVar(cf, 2, 1);
    m = outer(); fMsg(m, 30, cf);
    if (!sendMsg(c, m) || !expectOk(c, 31)) return false;
    pairMs = millis();
    err = "";
    return true;   // telewizor pokazuje teraz kod
}

static B rsaPart(const mbedtls_pk_context* pk, bool modulus)
{
    B out;
    mbedtls_rsa_context* r = mbedtls_pk_rsa(*pk);
    mbedtls_mpi N, E;
    mbedtls_mpi_init(&N);
    mbedtls_mpi_init(&E);
    mbedtls_rsa_export(r, &N, nullptr, nullptr, nullptr, &E);
    mbedtls_mpi* x = modulus ? &N : &E;
    out.resize(mbedtls_mpi_size(x));
    mbedtls_mpi_write_binary(x, out.data(), out.size());
    mbedtls_mpi_free(&N);
    mbedtls_mpi_free(&E);
    return out;
}

static bool pairCode(String code)
{
    code.trim();
    code.toUpperCase();
    if (code.length() != 6) { err = "kod ma 6 znaków"; return false; }
    if (!pairCli || !pairCli->up || millis() - pairMs > 180000) { err = "parowanie wygasło – zacznij od nowa"; return false; }
    Tls& c = *pairCli;
    const mbedtls_x509_crt* sc = c.peer();
    if (!sc) { err = "brak certyfikatu telewizora"; return false; }
    mbedtls_pk_context ck;
    mbedtls_pk_init(&ck);
    if (mbedtls_pk_parse_key(&ck, (const uint8_t*)keyPem.c_str(), keyPem.length() + 1, nullptr, 0)) { mbedtls_pk_free(&ck); err = "zły klucz pilota"; return false; }
    B cm = rsaPart(&ck, true), ce = rsaPart(&ck, false);
    B sm = rsaPart(&sc->pk, true), se = rsaPart(&sc->pk, false);
    mbedtls_pk_free(&ck);
    uint8_t cb[3];
    for (int i = 0; i < 3; i++) cb[i] = strtoul(code.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16);
    uint8_t h[32];
    mbedtls_sha256_context s;
    mbedtls_sha256_init(&s);
    mbedtls_sha256_starts_ret(&s, 0);
    mbedtls_sha256_update_ret(&s, cm.data(), cm.size());
    mbedtls_sha256_update_ret(&s, ce.data(), ce.size());
    mbedtls_sha256_update_ret(&s, sm.data(), sm.size());
    mbedtls_sha256_update_ret(&s, se.data(), se.size());
    mbedtls_sha256_update_ret(&s, cb + 1, 2);
    mbedtls_sha256_finish_ret(&s, h);
    mbedtls_sha256_free(&s);
    if (h[0] != cb[0]) { err = "zły kod – sprawdź znaki na ekranie telewizora"; return false; }
    B sec; fBytes(sec, 1, h, 32);
    B m = outer(); fMsg(m, 40, sec);
    bool ok = sendMsg(c, m) && expectOk(c, 41);
    c.stop();
    delete pairCli;
    pairCli = nullptr;
    if (ok) { paired = true; saveState(); err = ""; }
    return ok;
}

// ---------------------------------------------------------------- sesja pilota (port 6466)
// Łączy się, przechodzi powitanie, wykonuje polecenia i rozłącza.
struct Act { int key; String link; };

static bool session(const std::vector<Act>& acts, bool powerOn = false)
{
    if (!paired) { err = "telewizor nie jest sparowany"; return false; }
    if (!ensureKeys()) return false;
    Tls c;
    if (!connectTls(c, 6466)) { power = 0; return false; }
    bool active = false, started = false;
    uint32_t t0 = millis();
    while (millis() - t0 < 4000 && !(active && started)) {
        B r;
        if (!readMsg(c, r, 4000 - (millis() - t0))) break;
        std::vector<Field> fs;
        if (!parse(r.data(), r.size(), fs)) continue;
        if (get(fs, 1)) {   // konfiguracja
            B di; fStr(di, 1, "PanelDomu"); fStr(di, 2, "Okty"); fVar(di, 3, 1); fStr(di, 4, "1"); fStr(di, 5, "atvremote"); fStr(di, 6, "1.0.0");
            B rc; fVar(rc, 1, 622); fMsg(rc, 2, di);
            B m; fMsg(m, 1, rc);
            sendMsg(c, m);
        } else if (get(fs, 2)) {   // aktywacja
            B sa; fVar(sa, 1, 622);
            B m; fMsg(m, 2, sa);
            sendMsg(c, m);
            active = true;
        } else if (const Field* p = get(fs, 8)) {   // ping
            std::vector<Field> pf;
            parse(p->p, p->n, pf);
            const Field* v = get(pf, 1);
            B pr; fVar(pr, 1, v ? v->v : 0);
            B m; fMsg(m, 9, pr);
            sendMsg(c, m);
        } else if (const Field* st = get(fs, 40)) {   // stan zasilania
            std::vector<Field> sf;
            parse(st->p, st->n, sf);
            const Field* v = get(sf, 1);
            power = (v && v->v) ? 1 : 0;
            started = true;
        } else if (get(fs, 3)) {
            err = "telewizor zgłosił błąd – może trzeba sparować ponownie";
        }
    }
    if (!active) { c.stop(); err = "telewizor nie przyjął połączenia pilota (sparuj ponownie?)"; return false; }
    if (powerOn && power == 0) {
        B k; fVar(k, 1, 26); fVar(k, 2, 3);
        B m; fMsg(m, 10, k);
        sendMsg(c, m);
        delay(400);
    }
    for (auto& a : acts) {
        B m;
        if (a.link.length()) { B l; fStr(l, 1, a.link); fMsg(m, 90, l); }
        else { B k; fVar(k, 1, a.key); fVar(k, 2, 3); fMsg(m, 10, k); }
        sendMsg(c, m);
        if (a.key == 26) power = power == 1 ? 0 : 1;
        delay(120);
    }
    // krótko obsługujemy odpowiedzi (ping), żeby telewizor zdążył wykonać polecenia
    uint32_t t1 = millis();
    while (millis() - t1 < 500) {
        B r;
        if (!readMsg(c, r, 200)) continue;
        std::vector<Field> fs;
        if (parse(r.data(), r.size(), fs)) {
            if (const Field* st = get(fs, 40)) { std::vector<Field> sf; parse(st->p, st->n, sf); const Field* v = get(sf, 1); power = (v && v->v) ? 1 : 0; }
        }
    }
    c.stop();
    err = "";
    return true;
}

}  // namespace atv
