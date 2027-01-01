// Klient TLS na mbedtls (bez weryfikacji serwera, opcjonalny certyfikat klienta).
// Przygotował Okty.
#pragma once
#include <Arduino.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/error.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/pk.h>
#include <functional>

// wywoływane przed każdym nowym połączeniem TLS – zwalnia pamięć (np. wstrzymuje stałe połączenie)
static std::function<void()> tlsBeforeConnect;
static std::function<void()> tlsAfterClose;   // po zamknięciu – można wznowić to, co wstrzymano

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
    bool up = false, inited = false, noHook = false;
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
    bool connect(const String& host, uint16_t port, const String& crtPem = "", const String& keyPem = "")
    {
        stop();
        if (!noHook && tlsBeforeConnect) tlsBeforeConnect();
        init();
        int r;
        if ((r = mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &ent, (const uint8_t*)"atv", 3))) { err = estr(r); return false; }
        bool own = crtPem.length() && keyPem.length();
        if (own && (r = mbedtls_x509_crt_parse(&crt, (const uint8_t*)crtPem.c_str(), crtPem.length() + 1))) { err = "certyfikat: " + estr(r); return false; }
        if (own && (r = mbedtls_pk_parse_key(&key, (const uint8_t*)keyPem.c_str(), keyPem.length() + 1, nullptr, 0))) { err = "klucz: " + estr(r); return false; }
        if ((r = mbedtls_net_connect(&net, host.c_str(), String(port).c_str(), MBEDTLS_NET_PROTO_TCP))) { err = "TCP"; return false; }
        mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);   // telewizor ma certyfikat samopodpisany
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &rng);
        if (own) mbedtls_ssl_conf_own_cert(&conf, &crt, &key);
        mbedtls_ssl_conf_read_timeout(&conf, 5000);
        if ((r = mbedtls_ssl_setup(&ssl, &conf))) { err = estr(r); return false; }
        mbedtls_ssl_set_hostname(&ssl, host.c_str());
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
    // odczyt do n bajtów; 0 = koniec czasu, -1 = połączenie zamknięte
    int readSome(uint8_t* d, size_t n, uint32_t tmo)
    {
        mbedtls_ssl_conf_read_timeout(&conf, tmo ? tmo : 1);
        for (;;) {
            int r = mbedtls_ssl_read(&ssl, d, n);
            if (r > 0) return r;
            if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            if (r == MBEDTLS_ERR_SSL_TIMEOUT) return 0;
            up = false;
            return -1;
        }
    }
    const mbedtls_x509_crt* peer() { return mbedtls_ssl_get_peer_cert(&ssl); }
    void stop()
    {
        if (!inited) return;
        struct After { bool on; ~After() { if (on && tlsAfterClose) tlsAfterClose(); } } after{!noHook};
        if (up) mbedtls_ssl_close_notify(&ssl);
        up = false;
        mbedtls_net_free(&net); mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
        mbedtls_ctr_drbg_free(&rng); mbedtls_entropy_free(&ent); mbedtls_x509_crt_free(&crt); mbedtls_pk_free(&key);
        inited = false;
    }
};
