/* SPDX-License-Identifier: Apache-2.0
 *
 * test_kat_ct.c —
 *   1. Deterministic Known-Answer Tests (KAT) for Rempart2 key derivation and M1 auth.
 *   2. Statistical constant-time verification (Welch's t-test, dudect methodology).
 *   3. Real UDP loopback handshake latency (actual kernel UDP sockets, 5 datagrams/hs).
 */
#include "config/qn_conf.h"
#include "core/qn_peer.h"
#include "network/qn_udp.h"
#include "protocol/qn_fragment.h"
#include "protocol/qn_handshake.h"
#include "protocol/qn_transport.h"
#include "util/qn_util.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void print_hex_line(const char *label, const uint8_t *buf, size_t len)
{
	printf("  %-12s = ", label);
	for (size_t i = 0; i < len; i++)
		printf("%02x", buf[i]);
	printf("\n");
}

/* ═══════════════════════════ 1. Deterministic KAT ═══════════════════════════ */

static void run_kat(void)
{
	uint8_t master[QN_MASTER_LEN], sid[QN_SERVER_ID_LEN], cid[QN_CLIENT_ID_LEN];
	uint8_t psk[QN_PSK_LEN];
	struct qn_peer_keys k;

	for (size_t i = 0; i < QN_MASTER_LEN; i++) master[i] = (uint8_t)i;
	for (size_t i = 0; i < QN_SERVER_ID_LEN; i++) sid[i] = (uint8_t)(0xa0 + i);
	for (size_t i = 0; i < QN_CLIENT_ID_LEN; i++) cid[i] = (uint8_t)(0xb0 + i);

	if (qn_psk_for_client(psk, master, sid, cid, 1) != 0 ||
	    qn_peer_keys_derive(&k, psk) != 0)
		abort();

	/* Deterministic M1 auth vector: fixed idx_I, valid all-zero ek_e, fixed ts */
	uint32_t idx_i = 0x01020304U;
	uint64_t ts_ns = 1765290000000000000ULL;
	uint8_t ek[QN_EK_LEN] = { 0 };
	uint8_t h[QN_HASH_LEN], idxb[4], tsb[QN_TS_LEN], pad[QN_TS_LEN], ts_enc[QN_TS_LEN];
	uint8_t msg[sizeof(QN_M1_AUTH_LABEL) - 1 + QN_HASH_LEN + QN_TS_LEN];
	uint8_t t[QN_HASH_LEN], ck1[QN_HASH_LEN], k_auth[QN_KEY_LEN], tag[QN_HS_MAC_LEN];

	memcpy(h, k.h_p, QN_HASH_LEN);
	qn_put_le32(idxb, idx_i);
	qn_mix_hash(h, idxb, 4);
	qn_mix_hash(h, ek, QN_EK_LEN);

	qn_put_le64(tsb, ts_ns);
	memcpy(msg, QN_M1_AUTH_LABEL, sizeof(QN_M1_AUTH_LABEL) - 1);
	memcpy(msg + sizeof(QN_M1_AUTH_LABEL) - 1, h, QN_HASH_LEN);
	memcpy(msg + sizeof(QN_M1_AUTH_LABEL) - 1 + QN_HASH_LEN, tsb, QN_TS_LEN);
	qn_hmac(t, psk, QN_PSK_LEN, msg, sizeof(msg));
	qn_hkdf_extract(ck1, k.ck_s, QN_HASH_LEN, t, QN_HASH_LEN);

	qn_expand_label(pad, QN_TS_LEN, k.ck_s, QN_HASH_LEN, "m1 ts", h, QN_HASH_LEN);
	for (size_t i = 0; i < QN_TS_LEN; i++)
		ts_enc[i] = tsb[i] ^ pad[i];
	qn_mix_hash(h, ts_enc, QN_TS_LEN);
	qn_expand_label(k_auth, QN_KEY_LEN, ck1, QN_HASH_LEN, "m1 auth", h, QN_HASH_LEN);
	qn_mac32(tag, k_auth, QN_KEY_LEN, h, QN_HASH_LEN);

	printf("=== 1. Deterministic KAT (Rempart2_NNpsk0_MLKEM1024_ChaChaPoly_SHA384) ===\n");
	print_hex_line("MasterKey", master, QN_MASTER_LEN);
	print_hex_line("ServerID", sid, QN_SERVER_ID_LEN);
	print_hex_line("ClientID", cid, QN_CLIENT_ID_LEN);
	printf("  %-12s = 1\n", "KeyGen");
	print_hex_line("psk_X", psk, QN_PSK_LEN);
	print_hex_line("ck_s", k.ck_s, QN_HASH_LEN);
	print_hex_line("pid", k.pid, QN_PID_LEN);
	print_hex_line("K_mac1_I", k.mac1_i, QN_KEY_LEN);
	print_hex_line("K_mac1_R", k.mac1_r, QN_KEY_LEN);
	print_hex_line("K_cookie", k.cookie_key, QN_KEY_LEN);
	print_hex_line("h_p", k.h_p, QN_HASH_LEN);
	print_hex_line("ts_enc", ts_enc, QN_TS_LEN);
	print_hex_line("tag", tag, QN_HS_MAC_LEN);
	printf("\n");
}

/* ═══════════ 2. Statistical Constant-Time Check (Welch's t-test) ═══════════ */

struct welford {
	double n, mean, m2;
};

static void welford_add(struct welford *w, double x)
{
	w->n += 1.0;
	double d = x - w->mean;
	w->mean += d / w->n;
	w->m2 += d * (x - w->mean);
}

static double welch_t(const struct welford *a, const struct welford *b)
{
	double va = a->m2 / (a->n - 1.0);
	double vb = b->m2 / (b->n - 1.0);
	double den = sqrt(va / a->n + vb / b->n);
	return den > 0.0 ? (a->mean - b->mean) / den : 0.0;
}

static void run_ct_tests(void)
{
	printf("=== 2. Statistical Constant-Time Verification (Welch's t-test, |t| < 4.5) ===\n");

	/* (a) qn_ct_equal: mismatch at byte 0 vs mismatch at byte 31 */
	{
		const int N = 100000;
		uint8_t ref[32], c0[32], c1[32];
		memset(ref, 0x55, sizeof(ref));
		memcpy(c0, ref, sizeof(ref)); c0[0]  ^= 0x01;
		memcpy(c1, ref, sizeof(ref)); c1[31] ^= 0x01;
		struct welford w0 = { 0 }, w1 = { 0 };
		volatile int sink = 0;

		uint64_t rng = 0x123456789abcdef0ULL;
		for (int i = -10000; i < N * 2; i++) {
			rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
			int cls = (int)(rng & 1ULL);
			const uint8_t *cand = cls ? c1 : c0;
			uint64_t t0 = qn_now_mono_ns();
			sink ^= qn_ct_equal(ref, cand, 32);
			uint64_t t1 = qn_now_mono_ns();
			if (i >= 0) {
				double d = (double)(t1 - t0);
				if (d < 5000.0) welford_add(cls ? &w1 : &w0, d);
			}
		}
		(void)sink;
		double tval = welch_t(&w0, &w1);
		printf("  qn_ct_equal (32 B, byte 0 vs byte 31, N=%d):  t = %+6.2f  [%s]\n",
		       N, tval, fabs(tval) < 4.5 ? "PASS" : "WARN");
	}

	/* (b) qn_frag_mac1_ok: valid MAC1 vs invalid MAC1 (diff at byte 0) */
	{
		const int N = 40000;
		struct qn_peer_keys k;
		uint8_t psk[QN_PSK_LEN], m1[QN_M1_LEN] = { 0 };
		uint8_t f_ok[QN_FRAG_MAX_LEN], f_bad[QN_FRAG_MAX_LEN];
		struct qn_frag_view v_ok, v_bad;
		memset(psk, 0x42, sizeof(psk));
		qn_peer_keys_derive(&k, psk);
		size_t fl = qn_frag_build(f_ok, m1, QN_M1_LEN, 0, 1, k.pid, k.mac1_i, NULL);
		memcpy(f_bad, f_ok, fl);
		f_bad[fl - QN_MAC_LEN] ^= 0x01;
		qn_frag_parse(&v_ok, f_ok, fl);
		qn_frag_parse(&v_bad, f_bad, fl);
		struct welford w0 = { 0 }, w1 = { 0 };
		volatile int sink = 0;

		uint64_t rng = 0xfedcba9876543210ULL;
		for (int i = -4000; i < N * 2; i++) {
			rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
			int cls = (int)(rng & 1ULL);
			uint64_t t0 = qn_now_mono_ns();
			sink ^= cls ? qn_frag_mac1_ok(&v_bad, f_bad, k.mac1_i)
			            : qn_frag_mac1_ok(&v_ok,  f_ok,  k.mac1_i);
			uint64_t t1 = qn_now_mono_ns();
			if (i >= 0) {
				double d = (double)(t1 - t0);
				if (d < 20000.0) welford_add(cls ? &w1 : &w0, d);
			}
		}
		(void)sink;
		double tval = welch_t(&w0, &w1);
		printf("  qn_frag_mac1_ok (valid vs forged, N=%d):      t = %+6.2f  [%s]\n",
		       N, tval, fabs(tval) < 4.5 ? "PASS" : "WARN");
	}

	/* (c) ML-KEM implicit rejection: valid ct vs tampered ct in qn_kem_decaps */
	{
		const int N = 10000;
		uint8_t ek[QN_EK_LEN], dk[QN_DK_LEN], ct_ok[QN_CT_LEN], ct_bad[QN_CT_LEN], ss[QN_SS_LEN];
		qn_kem_keygen(ek, dk);
		qn_kem_encaps(ct_ok, ss, ek);
		memcpy(ct_bad, ct_ok, QN_CT_LEN);
		ct_bad[0] ^= 0xff;
		struct welford w0 = { 0 }, w1 = { 0 };
		volatile uint8_t sink = 0;

		uint64_t rng = 0x0123456789abcdefULL;
		for (int i = -1000; i < N * 2; i++) {
			rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
			int cls = (int)(rng & 1ULL);
			uint64_t t0 = qn_now_mono_ns();
			qn_kem_decaps(ss, cls ? ct_bad : ct_ok, dk);
			sink ^= ss[0];
			uint64_t t1 = qn_now_mono_ns();
			if (i >= 0) {
				double d = (double)(t1 - t0);
				if (d < 200000.0) welford_add(cls ? &w1 : &w0, d);
			}
		}
		(void)sink;
		double tval = welch_t(&w0, &w1);
		printf("  qn_kem_decaps (valid vs tampered ct, N=%d):   t = %+6.2f  [%s]\n\n",
		       N, tval, fabs(tval) < 4.5 ? "PASS" : "WARN");
	}
}

/* ═══════════ 3. Real UDP Loopback Handshake Latency (kernel sockets) ═══════════ */

static int cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}

static void run_udp_bench(void)
{
	struct qn_peer_keys ki, kr;
	uint8_t psk[QN_PSK_LEN];
	memset(psk, 0x42, sizeof(psk));
	qn_peer_keys_derive(&ki, psk);
	qn_peer_keys_derive(&kr, psk);

	int sfd = qn_udp_open_server(51899);
	struct qn_addr dst;
	if (sfd < 0 || qn_udp_resolve(&dst, "127.0.0.1", "51899") != 0)
		abort();
	int cfd = qn_udp_open_client(&dst);
	if (cfd < 0)
		abort();

	const int WARM = 50, ITERS = 500;
	uint64_t samples[ITERS];
	uint64_t last_ts = 0, ts = 1000;

	for (int it = -WARM; it < ITERS; it++) {
		struct qn_hs_initiator hs;
		struct qn_session si, sr;
		struct qn_reasm ra, rb;
		uint8_t m1[QN_M1_LEN], m2[QN_M2_LEN], f[QN_FRAG_MAX_LEN], buf[QN_MAX_DATAGRAM];
		struct qn_addr src;
		struct qn_frag_view v;

		uint64_t t0 = qn_now_mono_ns();

		/* Client creates and sends 2 M1 fragments over real UDP */
		qn_hs_create_m1(&ki, &hs, ++ts, m1);
		for (unsigned i = 0; i < QN_FRAG_COUNT; i++) {
			size_t fl = qn_frag_build(f, m1, QN_M1_LEN, i, hs.idx_i, ki.pid, ki.mac1_i, NULL);
			if (qn_udp_send(cfd, &dst, f, fl) != 0) abort();
		}

		/* Server receives 2 M1 fragments, consumes M1, sends 2 M2 fragments */
		qn_reasm_clear(&ra);
		for (unsigned i = 0; i < QN_FRAG_COUNT; i++) {
			ssize_t n = qn_udp_recv(sfd, buf, sizeof(buf), &src, 1000);
			if (n <= 0 || qn_frag_parse(&v, buf, (size_t)n) != 0 ||
			    !qn_frag_mac1_ok(&v, buf, kr.mac1_i) ||
			    qn_reasm_add(&ra, &v, QN_M1_LEN, 1) < 0) abort();
		}
		if (qn_hs_consume_m1_create_m2(&kr, ra.buf, &last_ts, (uint32_t)ts, m2, &sr) != QN_HS_OK)
			abort();
		for (unsigned i = 0; i < QN_FRAG_COUNT; i++) {
			size_t fl = qn_frag_build(f, m2, QN_M2_LEN, i, sr.remote_idx, kr.pid, kr.mac1_r, NULL);
			if (qn_udp_send(sfd, &src, f, fl) != 0) abort();
		}

		/* Client receives 2 M2 fragments, consumes M2, sends 29 B keepalive */
		qn_reasm_clear(&rb);
		for (unsigned i = 0; i < QN_FRAG_COUNT; i++) {
			struct qn_addr from;
			ssize_t n = qn_udp_recv(cfd, buf, sizeof(buf), &from, 1000);
			if (n <= 0 || qn_frag_parse(&v, buf, (size_t)n) != 0 ||
			    !qn_frag_mac1_ok(&v, buf, ki.mac1_r) ||
			    qn_reasm_add(&rb, &v, QN_M2_LEN, 1) < 0) abort();
		}
		if (qn_hs_consume_m2(&ki, &hs, rb.buf, &si) != QN_HS_OK)
			abort();
		uint8_t ka[QN_DATA_MIN_LEN], out[64];
		size_t kl = qn_transport_seal(&si, NULL, 0, ka, sizeof(ka));
		if (!kl || qn_udp_send(cfd, &dst, ka, kl) != 0) abort();

		/* Server receives and opens keepalive (session confirmed) */
		ssize_t kn = qn_udp_recv(sfd, buf, sizeof(buf), &src, 1000);
		if (kn <= 0 || qn_transport_open(&sr, buf, (size_t)kn, out, sizeof(out)) != 0)
			abort();

		uint64_t t1 = qn_now_mono_ns();
		if (it >= 0)
			samples[it] = t1 - t0;
	}

	qsort(samples, ITERS, sizeof(samples[0]), cmp_u64);
	double sum = 0;
	for (int i = 0; i < ITERS; i++) sum += (double)samples[i];
	printf("=== 3. Real UDP Loopback Handshake (5 datagrams, 127.0.0.1, N=%d) ===\n", ITERS);
	printf("  Median: %.1f us   Mean: %.1f us   p95: %.1f us   Rate: %.0f hs/s\n",
	       (double)samples[ITERS / 2] / 1e3,
	       (sum / ITERS) / 1e3,
	       (double)samples[(ITERS * 95) / 100] / 1e3,
	       1e9 / (double)samples[ITERS / 2]);

	close(cfd);
	close(sfd);
}

int main(void)
{
	if (qn_crypto_init() != 0)
		return 1;
	run_kat();
	run_ct_tests();
	run_udp_bench();
	return 0;
}
