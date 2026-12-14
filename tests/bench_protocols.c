/* SPDX-License-Identifier: Apache-2.0
 *
 * bench_protocols.c — Reproducible micro-benchmark comparing:
 *   1. Rempart2 (ML-KEM-1024 + PSK, leancrypto)
 *   2. WireGuard cryptographic handshake (Noise_IKpsk2_25519, OpenSSL 3.5)
 *   3. TLS 1.3 psk_dhe_ke + MLKEM1024 (OpenSSL 3.5, BIO_pair)
 *   4. TLS 1.3 psk_dhe_ke + SecP384r1MLKEM1024 (OpenSSL 3.5, RFC 10024, BIO_pair)
 *   5. DTLS 1.2 ECDHE-PSK-CHACHA20-POLY1305 (OpenSSL 3.5, BIO_pair)
 *   6. DoS rejection cost: Rempart2 (secret MAC1) vs WireGuard (public MAC1 -> X25519 DH)
 *   7. Transport throughput: Rempart2 ChaCha20-Poly1305 (1400 B payloads)
 */
#include "core/qn_peer.h"
#include "protocol/qn_fragment.h"
#include "protocol/qn_handshake.h"
#include "protocol/qn_transport.h"
#include "util/qn_util.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WARMUP 100
#define ITERS  1000
#define DOS_ITERS 50000

static int cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}

static void print_stats(const char *name, uint64_t *samples, size_t n, size_t wire_bytes)
{
	qsort(samples, n, sizeof(samples[0]), cmp_u64);
	double sum = 0;
	for (size_t i = 0; i < n; i++)
		sum += (double)samples[i];
	double mean_us = (sum / (double)n) / 1e3;
	double med_us  = (double)samples[n / 2] / 1e3;
	double p95_us  = (double)samples[(n * 95) / 100] / 1e3;
	double hps     = 1e6 / med_us;
	printf("  %-44s | %7.1f us | %7.1f us | %7.1f us | %8.0f hs/s | %5zu B\n",
	       name, med_us, mean_us, p95_us, hps, wire_bytes);
}

/* ═══════════════════════════ 1. Rempart2 ═══════════════════════════ */

static void bench_rempart2(void)
{
	struct qn_peer_keys ki, kr;
	struct qn_hs_initiator hs;
	struct qn_session si, sr;
	uint8_t psk[QN_PSK_LEN], m1[QN_M1_LEN], m2[QN_M2_LEN], f[QN_FRAG_MAX_LEN];
	struct qn_reasm ra, rb;
	struct qn_frag_view v;
	uint64_t last_ts = 0, ts = 1000;
	uint64_t tot[ITERS], t_m1[ITERS], t_srv[ITERS], t_m2[ITERS];
	size_t wire = 0;

	memset(psk, 0x42, sizeof(psk));
	if (qn_peer_keys_derive(&ki, psk) != 0 || qn_peer_keys_derive(&kr, psk) != 0)
		abort();

	for (int it = -WARMUP; it < ITERS; it++) {
		size_t w = 0;
		uint64_t t0 = qn_now_mono_ns();
		if (qn_hs_create_m1(&ki, &hs, ++ts, m1) != QN_HS_OK)
			abort();
		qn_reasm_clear(&ra);
		for (unsigned i = 0; i < QN_FRAG_COUNT; i++) {
			size_t fl = qn_frag_build(f, m1, QN_M1_LEN, i, hs.idx_i, ki.pid, ki.mac1_i, NULL);
			w += fl;
			if (qn_frag_parse(&v, f, fl) != 0 || !qn_frag_mac1_ok(&v, f, kr.mac1_i) ||
			    qn_reasm_add(&ra, &v, QN_M1_LEN, 1) < 0)
				abort();
		}
		uint64_t t1 = qn_now_mono_ns();
		if (qn_hs_consume_m1_create_m2(&kr, ra.buf, &last_ts, (uint32_t)ts, m2, &sr) != QN_HS_OK)
			abort();
		uint64_t t2 = qn_now_mono_ns();
		qn_reasm_clear(&rb);
		for (unsigned i = 0; i < QN_FRAG_COUNT; i++) {
			size_t fl = qn_frag_build(f, m2, QN_M2_LEN, i, sr.remote_idx, kr.pid, kr.mac1_r, NULL);
			w += fl;
			if (qn_frag_parse(&v, f, fl) != 0 || !qn_frag_mac1_ok(&v, f, ki.mac1_r) ||
			    qn_reasm_add(&rb, &v, QN_M2_LEN, 1) < 0)
				abort();
		}
		if (qn_hs_consume_m2(&ki, &hs, rb.buf, &si) != QN_HS_OK)
			abort();
		uint64_t t3 = qn_now_mono_ns();

		if (it >= 0) {
			tot[it]   = t3 - t0;
			t_m1[it]  = t1 - t0;
			t_srv[it] = t2 - t1;
			t_m2[it]  = t3 - t2;
			wire = w;
		}
	}
	print_stats("Rempart2 (ML-KEM-1024 + PSK, full)", tot, ITERS, wire);
	print_stats("  -> Rempart2 M1 (client KeyGen+frag)", t_m1, ITERS, 1681);
	print_stats("  -> Rempart2 M1->M2 (server Encaps)", t_srv, ITERS, 1669);
	print_stats("  -> Rempart2 M2 (client Decaps)", t_m2, ITERS, 0);

	/* Transport throughput (1400 B payload, seal + open) */
	uint8_t pt[1400], pkt[1500], out[1500];
	memset(pt, 0x5a, sizeof(pt));
	size_t kl = qn_transport_seal(&si, NULL, 0, pkt, sizeof(pkt));
	if (!kl || qn_transport_open(&sr, pkt, kl, out, sizeof(out)) != 0)
		abort();
	const int NDATA = 50000;
	uint64_t d0 = qn_now_mono_ns();
	for (int i = 0; i < NDATA; i++) {
		size_t pl = qn_transport_seal(&si, pt, sizeof(pt), pkt, sizeof(pkt));
		if (!pl || qn_transport_open(&sr, pkt, pl, out, sizeof(out)) != (long)sizeof(pt))
			abort();
	}
	uint64_t d1 = qn_now_mono_ns();
	double secs = (double)(d1 - d0) / 1e9;
	double mbps = ((double)NDATA * sizeof(pt) / (1024.0 * 1024.0)) / secs;
	printf("  Rempart2 transport (1400 B seal+open):       %.1f MB/s (%.2f Gbps)\n",
	       mbps, mbps * 8.0 / 1000.0);

	/* DoS: forged M1 fragment rejected at secret MAC1 */
	qn_hs_create_m1(&ki, &hs, ++ts, m1);
	size_t fl = qn_frag_build(f, m1, QN_M1_LEN, 0, hs.idx_i, ki.pid, ki.mac1_i, NULL);
	f[fl - 1] ^= 0xff;
	uint64_t s0 = qn_now_mono_ns();
	int rejected = 0;
	for (int i = 0; i < DOS_ITERS; i++) {
		if (qn_frag_parse(&v, f, fl) == 0 && !qn_frag_mac1_ok(&v, f, kr.mac1_i))
			rejected++;
	}
	uint64_t s1 = qn_now_mono_ns();
	if (rejected != DOS_ITERS)
		abort();
	double ns_per_pkt = (double)(s1 - s0) / DOS_ITERS;
	printf("  DoS forged M1 — Rempart2 (secret MAC1):      %.0f ns/pkt (%.2f Mpkt/s)\n",
	       ns_per_pkt, 1e3 / ns_per_pkt);
}

/* ═════════ 2. WireGuard crypto handshake (Noise_IKpsk2_25519) ═════════ */

static EVP_PKEY *x25519_keygen(void)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
	EVP_PKEY *k = NULL;
	if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &k) <= 0)
		abort();
	EVP_PKEY_CTX_free(ctx);
	return k;
}

static void x25519_dh(EVP_PKEY *priv, EVP_PKEY *pub, uint8_t out[32])
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
	size_t len = 32;
	if (!ctx || EVP_PKEY_derive_init(ctx) <= 0 || EVP_PKEY_derive_set_peer(ctx, pub) <= 0 ||
	    EVP_PKEY_derive(ctx, out, &len) <= 0)
		abort();
	EVP_PKEY_CTX_free(ctx);
}

static void aead_chacha(const uint8_t key[32], const uint8_t *pt, size_t len, uint8_t *out)
{
	uint8_t nonce[12] = { 0 };
	int outl = 0, tmpl = 0;
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx ||
	    EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key, nonce) != 1 ||
	    (len && EVP_EncryptUpdate(ctx, out, &outl, pt, (int)len) != 1) ||
	    EVP_EncryptFinal_ex(ctx, out + outl, &tmpl) != 1 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out + len) != 1)
		abort();
	EVP_CIPHER_CTX_free(ctx);
}

static void blake2s_hash(const uint8_t *in, size_t len, uint8_t out[32])
{
	unsigned int olen = 32;
	if (EVP_Digest(in, len, out, &olen, EVP_blake2s256(), NULL) != 1)
		abort();
}

static void bench_wireguard_crypto(void)
{
	EVP_PKEY *sI = x25519_keygen(), *sR = x25519_keygen();
	uint8_t ss[32], h[32] = { 0 }, buf[64] = { 0 };
	uint64_t tot[ITERS];

	for (int it = -WARMUP; it < ITERS; it++) {
		uint64_t t0 = qn_now_mono_ns();
		/* Initiator M1: KeyGen(eI), DH(eI, sR), AEAD(sI), DH(sI, sR), AEAD(TAI64N), MAC1 */
		EVP_PKEY *eI = x25519_keygen();
		x25519_dh(eI, sR, ss); blake2s_hash(ss, 32, h);
		aead_chacha(h, buf, 32, buf);
		x25519_dh(sI, sR, ss); blake2s_hash(ss, 32, h);
		aead_chacha(h, buf, 12, buf);
		blake2s_hash(buf, 64, h); /* MAC1 */

		/* Responder M1->M2: MAC1, DH(sR, eI), AEAD, DH(sR, sI), AEAD, KeyGen(eR), DH(eR, eI), DH(eR, sI), AEAD(empty), MAC1 */
		blake2s_hash(buf, 64, h);
		x25519_dh(sR, eI, ss); blake2s_hash(ss, 32, h);
		aead_chacha(h, buf, 32, buf);
		x25519_dh(sR, sI, ss); blake2s_hash(ss, 32, h);
		aead_chacha(h, buf, 12, buf);
		EVP_PKEY *eR = x25519_keygen();
		x25519_dh(eR, eI, ss); blake2s_hash(ss, 32, h);
		x25519_dh(eR, sI, ss); blake2s_hash(ss, 32, h);
		aead_chacha(h, NULL, 0, buf);
		blake2s_hash(buf, 64, h);

		/* Initiator M2: MAC1, DH(eI, eR), DH(sI, eR), AEAD(empty) */
		blake2s_hash(buf, 64, h);
		x25519_dh(eI, eR, ss); blake2s_hash(ss, 32, h);
		x25519_dh(sI, eR, ss); blake2s_hash(ss, 32, h);
		aead_chacha(h, NULL, 0, buf);

		uint64_t t1 = qn_now_mono_ns();
		EVP_PKEY_free(eI);
		EVP_PKEY_free(eR);
		if (it >= 0)
			tot[it] = t1 - t0;
	}
	print_stats("WireGuard crypto (Noise_IKpsk2_25519)", tot, ITERS, 148 + 92);

	/* DoS cost in WireGuard: public MAC1 passes -> responder must run DH(sR, eI) + AEAD */
	EVP_PKEY *eAtt = x25519_keygen();
	const int WG_DOS = 5000;
	uint64_t d0 = qn_now_mono_ns();
	for (int i = 0; i < WG_DOS; i++) {
		blake2s_hash(buf, 64, h);
		x25519_dh(sR, eAtt, ss);
		blake2s_hash(ss, 32, h);
		aead_chacha(h, buf, 32, buf);
	}
	uint64_t d1 = qn_now_mono_ns();
	double ns_per_pkt = (double)(d1 - d0) / WG_DOS;
	printf("  DoS forged M1 — WireGuard (public MAC1->DH): %.0f ns/pkt (%.2f Mpkt/s)\n",
	       ns_per_pkt, 1e3 / ns_per_pkt);

	EVP_PKEY_free(eAtt);
	EVP_PKEY_free(sI);
	EVP_PKEY_free(sR);
}

/* ═════════ 3 & 4. TLS 1.3 psk_dhe_ke (OpenSSL 3.5, BIO_pair) ═════════ */

static const uint8_t g_psk[32] = {
	1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
};
static const char g_psk_id[] = "rempart-bench-client";

static SSL_SESSION *make_psk_session(const SSL_CIPHER *cipher)
{
	SSL_SESSION *s = SSL_SESSION_new();
	if (!s || SSL_SESSION_set1_master_key(s, g_psk, sizeof(g_psk)) != 1 ||
	    SSL_SESSION_set_cipher(s, cipher) != 1 ||
	    SSL_SESSION_set_protocol_version(s, TLS1_3_VERSION) != 1)
		abort();
	return s;
}

static int tls13_client_psk_cb(SSL *ssl, const EVP_MD *md, const unsigned char **id,
                               size_t *idlen, SSL_SESSION **sess)
{
	(void)md;
	const SSL_CIPHER *c = SSL_CIPHER_find(ssl, (const unsigned char *)"\x13\x03"); /* TLS_CHACHA20_POLY1305_SHA256 */
	*id = (const unsigned char *)g_psk_id;
	*idlen = sizeof(g_psk_id) - 1;
	*sess = make_psk_session(c);
	return 1;
}

static int tls13_server_psk_cb(SSL *ssl, const unsigned char *identity, size_t identity_len,
                               SSL_SESSION **sess)
{
	if (identity_len != sizeof(g_psk_id) - 1 || memcmp(identity, g_psk_id, identity_len) != 0)
		return 0;
	const SSL_CIPHER *c = SSL_CIPHER_find(ssl, (const unsigned char *)"\x13\x03");
	*sess = make_psk_session(c);
	return 1;
}

static void bench_tls13_psk(const char *label, const char *group)
{
	SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
	SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
	if (!cctx || !sctx)
		abort();

	SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION);
	SSL_CTX_set_max_proto_version(cctx, TLS1_3_VERSION);
	SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
	SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION);
	if (SSL_CTX_set_ciphersuites(cctx, "TLS_CHACHA20_POLY1305_SHA256") != 1 ||
	    SSL_CTX_set_ciphersuites(sctx, "TLS_CHACHA20_POLY1305_SHA256") != 1 ||
	    SSL_CTX_set1_groups_list(cctx, group) != 1 ||
	    SSL_CTX_set1_groups_list(sctx, group) != 1) {
		fprintf(stderr, "OpenSSL failed to configure group %s\n", group);
		ERR_print_errors_fp(stderr);
		abort();
	}
	SSL_CTX_set_num_tickets(sctx, 0); /* pure 1-RTT comparison without NewSessionTicket */
	SSL_CTX_set_psk_use_session_callback(cctx, tls13_client_psk_cb);
	SSL_CTX_set_psk_find_session_callback(sctx, tls13_server_psk_cb);

	uint64_t tot[ITERS];
	size_t wire = 0;

	for (int it = -WARMUP; it < ITERS; it++) {
		SSL *cli = SSL_new(cctx), *srv = SSL_new(sctx);
		BIO *b1 = NULL, *b2 = NULL;
		if (BIO_new_bio_pair(&b1, 16384, &b2, 16384) != 1)
			abort();
		SSL_set_bio(cli, b1, b1);
		SSL_set_bio(srv, b2, b2);
		SSL_set_connect_state(cli);
		SSL_set_accept_state(srv);

		uint64_t t0 = qn_now_mono_ns();
		int c_ok = 0, s_ok = 0;
		for (int step = 0; step < 20 && (!c_ok || !s_ok); step++) {
			if (!c_ok) {
				int r = SSL_do_handshake(cli);
				if (r == 1) c_ok = 1;
				else if (SSL_get_error(cli, r) != SSL_ERROR_WANT_READ) {
					ERR_print_errors_fp(stderr);
					abort();
				}
			}
			if (!s_ok) {
				int r = SSL_do_handshake(srv);
				if (r == 1) s_ok = 1;
				else if (SSL_get_error(srv, r) != SSL_ERROR_WANT_READ) {
					ERR_print_errors_fp(stderr);
					abort();
				}
			}
		}
		uint64_t t1 = qn_now_mono_ns();
		if (!c_ok || !s_ok)
			abort();
		if (it >= 0) {
			tot[it] = t1 - t0;
			wire = BIO_number_written(b1) + BIO_number_written(b2);
		}
		SSL_free(cli);
		SSL_free(srv);
	}
	print_stats(label, tot, ITERS, wire);
	SSL_CTX_free(cctx);
	SSL_CTX_free(sctx);
}

/* ═════════ 5. DTLS 1.2 ECDHE-PSK-CHACHA20-POLY1305 (OpenSSL 3.5) ═════════ */

static unsigned int dtls_client_psk_cb(SSL *ssl, const char *hint, char *identity,
                                       unsigned int max_id, unsigned char *psk, unsigned int max_psk)
{
	(void)ssl; (void)hint;
	if (sizeof(g_psk_id) > max_id || sizeof(g_psk) > max_psk)
		return 0;
	memcpy(identity, g_psk_id, sizeof(g_psk_id));
	memcpy(psk, g_psk, sizeof(g_psk));
	return sizeof(g_psk);
}

static unsigned int dtls_server_psk_cb(SSL *ssl, const char *identity,
                                       unsigned char *psk, unsigned int max_psk)
{
	(void)ssl;
	if (strcmp(identity, g_psk_id) != 0 || sizeof(g_psk) > max_psk)
		return 0;
	memcpy(psk, g_psk, sizeof(g_psk));
	return sizeof(g_psk);
}

static void bench_dtls12_psk(void)
{
	SSL_CTX *cctx = SSL_CTX_new(DTLS_client_method());
	SSL_CTX *sctx = SSL_CTX_new(DTLS_server_method());
	if (!cctx || !sctx)
		abort();

	SSL_CTX_set_min_proto_version(cctx, DTLS1_2_VERSION);
	SSL_CTX_set_max_proto_version(cctx, DTLS1_2_VERSION);
	SSL_CTX_set_min_proto_version(sctx, DTLS1_2_VERSION);
	SSL_CTX_set_max_proto_version(sctx, DTLS1_2_VERSION);
	if (SSL_CTX_set_cipher_list(cctx, "ECDHE-PSK-CHACHA20-POLY1305") != 1 ||
	    SSL_CTX_set_cipher_list(sctx, "ECDHE-PSK-CHACHA20-POLY1305") != 1 ||
	    SSL_CTX_set1_groups_list(cctx, "X25519") != 1 ||
	    SSL_CTX_set1_groups_list(sctx, "X25519") != 1) {
		ERR_print_errors_fp(stderr);
		abort();
	}
	SSL_CTX_set_psk_client_callback(cctx, dtls_client_psk_cb);
	SSL_CTX_set_psk_server_callback(sctx, dtls_server_psk_cb);

	uint64_t tot[ITERS];
	size_t wire = 0;

	for (int it = -WARMUP; it < ITERS; it++) {
		SSL *cli = SSL_new(cctx), *srv = SSL_new(sctx);
		BIO *b1 = NULL, *b2 = NULL;
		if (BIO_new_bio_pair(&b1, 16384, &b2, 16384) != 1)
			abort();
		SSL_set_bio(cli, b1, b1);
		SSL_set_bio(srv, b2, b2);
		SSL_set_connect_state(cli);
		SSL_set_accept_state(srv);

		uint64_t t0 = qn_now_mono_ns();
		int c_ok = 0, s_ok = 0;
		for (int step = 0; step < 20 && (!c_ok || !s_ok); step++) {
			if (!c_ok) {
				int r = SSL_do_handshake(cli);
				if (r == 1) c_ok = 1;
				else if (SSL_get_error(cli, r) != SSL_ERROR_WANT_READ) {
					ERR_print_errors_fp(stderr);
					abort();
				}
			}
			if (!s_ok) {
				int r = SSL_do_handshake(srv);
				if (r == 1) s_ok = 1;
				else if (SSL_get_error(srv, r) != SSL_ERROR_WANT_READ) {
					ERR_print_errors_fp(stderr);
					abort();
				}
			}
		}
		uint64_t t1 = qn_now_mono_ns();
		if (!c_ok || !s_ok)
			abort();
		if (it >= 0) {
			tot[it] = t1 - t0;
			wire = BIO_number_written(b1) + BIO_number_written(b2);
		}
		SSL_free(cli);
		SSL_free(srv);
	}
	print_stats("DTLS 1.2 (ECDHE-PSK X25519, OpenSSL 3.5)", tot, ITERS, wire);
	SSL_CTX_free(cctx);
	SSL_CTX_free(sctx);
}

int main(void)
{
	if (qn_crypto_init() != 0)
		return 1;
	printf("Rempart2 comparative benchmark (%d warmup, %d iterations, single thread)\n", WARMUP, ITERS);
	printf("OpenSSL: %s\n\n", OpenSSL_version(OPENSSL_VERSION));
	printf("  %-44s | %10s | %10s | %10s | %13s | %7s\n",
	       "Protocol", "Median", "Mean", "p95", "Rate", "Wire");
	printf("  ---------------------------------------------+------------+------------+------------+---------------+--------\n");
	bench_rempart2();
	printf("  ---------------------------------------------+------------+------------+------------+---------------+--------\n");
	bench_wireguard_crypto();
	bench_tls13_psk("TLS 1.3 psk_dhe_ke + MLKEM1024 (OpenSSL 3.5)", "MLKEM1024");
	bench_tls13_psk("TLS 1.3 psk_dhe_ke + SecP384r1MLKEM1024", "SecP384r1MLKEM1024");
	bench_dtls12_psk();
	return 0;
}
