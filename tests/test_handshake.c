/* SPDX-License-Identifier: Apache-2.0
 *
 * test_handshake.c — In-memory tests of the Rempart2 handshake, fragments,
 * cookie and transport (no network).
 */
#include "config/qn_conf.h"
#include "config/qn_config.h"
#include "core/qn_peer.h"
#include "protocol/qn_cookie.h"
#include "protocol/qn_fragment.h"
#include "protocol/qn_handshake.h"
#include "protocol/qn_transport.h"
#include "util/qn_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail, g_pass;

#define CHECK(cond, name) do {                                         \
	if (cond) { g_pass++; printf("  ok    %s\n", name); }              \
	else      { g_fail++; printf("  FAIL  %s  (%s:%d)\n", name, __FILE__, __LINE__); } \
} while (0)

static void derive(struct qn_peer_keys *k, uint8_t fill)
{
	uint8_t psk[QN_PSK_LEN];
	memset(psk, fill, sizeof(psk));
	if (qn_peer_keys_derive(k, psk) != 0)
		abort();
}

/* Full exchange through fragmentation and reassembly */
static int run_handshake(const struct qn_peer_keys *ki, const struct qn_peer_keys *kr,
                         struct qn_hs_initiator *hs, uint64_t *last_ts, uint64_t ts,
                         struct qn_session *si, struct qn_session *sr)
{
	uint8_t m1[QN_M1_LEN], m2[QN_M2_LEN], f[QN_FRAG_MAX_LEN];
	struct qn_reasm ra, rb;
	struct qn_frag_view v;
	int rc;

	if (qn_hs_create_m1(ki, hs, ts, m1) != QN_HS_OK)
		return -100;

	qn_reasm_clear(&ra);
	for (unsigned i = 0; i < QN_FRAG_COUNT; i++) {
		size_t fl = qn_frag_build(f, m1, QN_M1_LEN, i, hs->idx_i, ki->pid, ki->mac1_i, NULL);
		if (qn_frag_parse(&v, f, fl) || !qn_frag_mac1_ok(&v, f, kr->mac1_i))
			return -101;
		if (qn_reasm_add(&ra, &v, QN_M1_LEN, 1) < 0)
			return -102;
	}
	rc = qn_hs_consume_m1_create_m2(kr, ra.buf, last_ts, 0x12345678, m2, sr);
	if (rc != QN_HS_OK)
		return rc;

	qn_reasm_clear(&rb);
	for (unsigned i = 0; i < QN_FRAG_COUNT; i++) {
		size_t fl = qn_frag_build(f, m2, QN_M2_LEN, i, sr->remote_idx, kr->pid, kr->mac1_r, NULL);
		if (qn_frag_parse(&v, f, fl) || !qn_frag_mac1_ok(&v, f, ki->mac1_r))
			return -103;
		if (qn_reasm_add(&rb, &v, QN_M2_LEN, 1) < 0)
			return -104;
	}
	return qn_hs_consume_m2(ki, hs, rb.buf, si);
}

static void test_sizes(void)
{
	printf("sizes\n");
	CHECK(QN_M1_LEN == 1621, "M1 = 1621 B");
	CHECK(QN_M2_LEN == 1609, "M2 = 1609 B");
	CHECK(QN_CR_LEN == 53, "Cookie Reply = 53 B");
	uint8_t m[QN_M1_LEN] = { 0 }, f[QN_FRAG_MAX_LEN], pid[QN_PID_LEN] = { 0 }, key[32] = { 0 };
	size_t a = qn_frag_build(f, m, QN_M1_LEN, 0, 1, pid, key, NULL);
	size_t b = qn_frag_build(f, m, QN_M1_LEN, 1, 1, pid, key, NULL);
	printf("        M1 on the wire: %zu + %zu = %zu B\n", a, b, a + b);
	CHECK(a == 841 && b == 840, "M1 fragments 841 + 840 B");
	a = qn_frag_build(f, m, QN_M2_LEN, 0, 1, pid, key, NULL);
	b = qn_frag_build(f, m, QN_M2_LEN, 1, 1, pid, key, NULL);
	printf("        M2 on the wire: %zu + %zu = %zu B\n", a, b, a + b);
	CHECK(a == 835 && b == 834, "M2 fragments 835 + 834 B");
}

/* RFC 8439 §2.8.2 AEAD test vector */
static void test_chacha_kat(void)
{
	static const char pt[] = "Ladies and Gentlemen of the class of '99: If I could offer you "
	                         "only one tip for the future, sunscreen would be it.";
	static const uint8_t nonce[12] = { 0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47 };
	static const uint8_t aad[12] = { 0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7 };
	static const uint8_t ct16[16] = { 0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb,
	                                  0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2 };
	static const uint8_t tag[16] = { 0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
	                                 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91 };
	uint8_t key[32], out[sizeof(pt) - 1 + 16], back[sizeof(pt)];
	size_t n = sizeof(pt) - 1;

	printf("ChaCha20-Poly1305 (RFC 8439 2.8.2)\n");
	for (int i = 0; i < 32; i++)
		key[i] = (uint8_t)(0x80 + i);
	qn_aead_seal(out, key, nonce, (const uint8_t *)pt, n, aad, sizeof(aad));
	CHECK(n == 114 && memcmp(out, ct16, 16) == 0 && memcmp(out + n, tag, 16) == 0,
	      "ciphertext and tag match the RFC vector");
	CHECK(qn_aead_open(back, key, nonce, out, n + 16, aad, sizeof(aad)) == 0 &&
	      memcmp(back, pt, n) == 0, "decrypts");
}

static void test_expand_label(void)
{
	printf("ExpandLabel\n");
	uint8_t s[48], a[48], b[48], c[48];
	memset(s, 7, sizeof(s));
	qn_expand_label(a, 48, s, 48, "x", NULL, 0);
	qn_expand_label(b, 48, s, 48, "x", NULL, 0);
	qn_expand_label(c, 48, s, 48, "y", NULL, 0);
	CHECK(memcmp(a, b, 48) == 0, "deterministic");
	CHECK(memcmp(a, c, 48) != 0, "label separation");
	uint8_t l[100];
	CHECK(qn_expand_label(l, 100, s, 48, "x", NULL, 0) == 0 && memcmp(l, a, 48) != 0,
	      "multi-block output (L is part of info)");
}

static void test_handshake_ok(void)
{
	struct qn_peer_keys ki, kr;
	struct qn_hs_initiator hs;
	struct qn_session si, sr;
	uint64_t last = 0;

	printf("handshake\n");
	derive(&ki, 0x42);
	derive(&kr, 0x42);
	CHECK(memcmp(ki.pid, kr.pid, QN_PID_LEN) == 0, "same PSK -> same pid");

	int rc = run_handshake(&ki, &kr, &hs, &last, 1000, &si, &sr);
	CHECK(rc == QN_HS_OK, "M1/M2 accepted");
	CHECK(memcmp(si.send_key, sr.recv_key, QN_KEY_LEN) == 0 &&
	      memcmp(si.recv_key, sr.send_key, QN_KEY_LEN) == 0, "transport keys match");
	CHECK(memcmp(si.send_key, si.recv_key, QN_KEY_LEN) != 0, "directional keys differ");
	CHECK(memcmp(si.send_iv, sr.recv_iv, QN_NONCE_LEN) == 0, "IVs match");
	CHECK(si.local_idx == sr.remote_idx && si.remote_idx == sr.local_idx, "indices cross");
	CHECK(!hs.pending, "initiator state erased (dk_e gone)");
	CHECK(last == 1000, "timestamp committed");

	/* Transport, both directions */
	uint8_t pkt[256], out[256];
	const char *msg = "bonjour Rempart2";
	size_t pl = qn_transport_seal(&sr, (const uint8_t *)msg, strlen(msg), pkt, sizeof(pkt));
	CHECK(pl == 0, "responder may not send before confirmation");

	size_t kl = qn_transport_seal(&si, NULL, 0, pkt, sizeof(pkt));
	CHECK(kl == QN_DATA_MIN_LEN && qn_transport_open(&sr, pkt, kl, out, sizeof(out)) == 0,
	      "keepalive 29 B confirms initiator");
	CHECK(sr.confirmed, "responder session confirmed");

	pl = qn_transport_seal(&si, (const uint8_t *)msg, strlen(msg), pkt, sizeof(pkt));
	long n = qn_transport_open(&sr, pkt, pl, out, sizeof(out));
	CHECK(n == (long)strlen(msg) && memcmp(out, msg, (size_t)n) == 0, "I -> R data");
	CHECK(qn_transport_open(&sr, pkt, pl, out, sizeof(out)) < 0, "replayed data rejected");
	pkt[pl - 1] ^= 1;
	CHECK(qn_transport_open(&sr, pkt, pl, out, sizeof(out)) < 0, "tampered data rejected");

	pl = qn_transport_seal(&sr, (const uint8_t *)msg, strlen(msg), pkt, sizeof(pkt));
	n = qn_transport_open(&si, pkt, pl, out, sizeof(out));
	CHECK(n == (long)strlen(msg) && memcmp(out, msg, (size_t)n) == 0, "R -> I data");

	/* Out-of-order within the window */
	uint8_t p1[64], p2[64];
	size_t l1 = qn_transport_seal(&si, (const uint8_t *)"a", 1, p1, sizeof(p1));
	size_t l2 = qn_transport_seal(&si, (const uint8_t *)"b", 1, p2, sizeof(p2));
	CHECK(qn_transport_open(&sr, p2, l2, out, sizeof(out)) == 1 &&
	      qn_transport_open(&sr, p1, l1, out, sizeof(out)) == 1, "reordering accepted");

	/* Second handshake: new keys */
	struct qn_session si2, sr2;
	rc = run_handshake(&ki, &kr, &hs, &last, 2000, &si2, &sr2);
	CHECK(rc == QN_HS_OK && memcmp(si2.send_key, si.send_key, QN_KEY_LEN) != 0,
	      "rekey gives fresh keys");
}

static void test_rejections(void)
{
	struct qn_peer_keys ki, kr, kx;
	struct qn_hs_initiator hs;
	struct qn_session si, sr;
	uint8_t m1[QN_M1_LEN], m2[QN_M2_LEN], f[QN_FRAG_MAX_LEN];
	struct qn_frag_view v;
	uint64_t last = 0;

	printf("rejections\n");
	derive(&ki, 0x42);
	derive(&kr, 0x42);
	derive(&kx, 0x43);

	/* Wrong PSK: MAC1 fails before anything else */
	qn_hs_create_m1(&kx, &hs, 10, m1);
	size_t fl = qn_frag_build(f, m1, QN_M1_LEN, 0, hs.idx_i, kr.pid, kx.mac1_i, NULL);
	qn_frag_parse(&v, f, fl);
	CHECK(!qn_frag_mac1_ok(&v, f, kr.mac1_i), "wrong PSK: MAC1 rejected");

	/* Reflection: an M1 fragment does not verify with the R->I key */
	fl = qn_frag_build(f, m1, QN_M1_LEN, 0, hs.idx_i, ki.pid, ki.mac1_i, NULL);
	qn_frag_parse(&v, f, fl);
	CHECK(!qn_frag_mac1_ok(&v, f, ki.mac1_r), "reflected fragment rejected");

	/* Tampered fragment header */
	f[QN_FRAG_OFF_IDX] ^= 1;
	CHECK(!qn_frag_mac1_ok(&v, f, ki.mac1_i), "tampered idx rejected by MAC1");

	/* Valid M1 then replay */
	qn_hs_create_m1(&ki, &hs, 500, m1);
	CHECK(qn_hs_consume_m1_create_m2(&kr, m1, &last, 1, m2, &sr) == QN_HS_OK, "fresh M1 accepted");
	CHECK(qn_hs_consume_m1_create_m2(&kr, m1, &last, 2, m2, &sr) == QN_HS_ERR_REPLAY,
	      "replayed M1 rejected (timestamp)");

	qn_hs_create_m1(&ki, &hs, 400, m1);
	CHECK(qn_hs_consume_m1_create_m2(&kr, m1, &last, 3, m2, &sr) == QN_HS_ERR_REPLAY,
	      "older timestamp rejected");

	/* Tampered c_ts / ek / idx_I */
	qn_hs_create_m1(&ki, &hs, 600, m1);
	m1[QN_M1_OFF_TS] ^= 1;
	CHECK(qn_hs_consume_m1_create_m2(&kr, m1, &last, 4, m2, &sr) == QN_HS_ERR_AUTH,
	      "tampered c_ts rejected");
	qn_hs_create_m1(&ki, &hs, 601, m1);
	m1[QN_M1_OFF_EK + 1500] ^= 0x01;
	int rc = qn_hs_consume_m1_create_m2(&kr, m1, &last, 5, m2, &sr);
	CHECK(rc == QN_HS_ERR_AUTH || rc == QN_HS_ERR_EK, "tampered ek_e rejected (transcript)");
	qn_hs_create_m1(&ki, &hs, 602, m1);
	m1[QN_M1_OFF_IDX] ^= 1;
	CHECK(qn_hs_consume_m1_create_m2(&kr, m1, &last, 6, m2, &sr) == QN_HS_ERR_AUTH,
	      "tampered idx_I rejected (transcript)");
	CHECK(last == 500, "failed M1 do not advance the timestamp");

	/* FIPS 203 §7.2 modulus check: coefficient 0xFFF >= q */
	qn_hs_create_m1(&ki, &hs, 700, m1);
	m1[QN_M1_OFF_EK] = 0xff;
	m1[QN_M1_OFF_EK + 1] |= 0x0f;
	CHECK(qn_hs_consume_m1_create_m2(&kr, m1, &last, 7, m2, &sr) == QN_HS_ERR_EK,
	      "ek_e with coefficient >= q rejected");

	/* Forged M2: tampered ct (implicit rejection) and c_conf; state survives */
	qn_hs_create_m1(&ki, &hs, 800, m1);
	CHECK(qn_hs_consume_m1_create_m2(&kr, m1, &last, 8, m2, &sr) == QN_HS_OK, "M1 accepted");
	m2[QN_M2_OFF_CT + 10] ^= 1;
	CHECK(qn_hs_consume_m2(&ki, &hs, m2, &si) == QN_HS_ERR_AUTH, "tampered ct rejected");
	m2[QN_M2_OFF_CT + 10] ^= 1;
	m2[QN_M2_OFF_CONF] ^= 1;
	CHECK(qn_hs_consume_m2(&ki, &hs, m2, &si) == QN_HS_ERR_AUTH, "tampered c_conf rejected");
	m2[QN_M2_OFF_CONF] ^= 1;
	CHECK(hs.pending && qn_hs_consume_m2(&ki, &hs, m2, &si) == QN_HS_OK,
	      "genuine M2 still accepted after forgeries");
	CHECK(qn_hs_consume_m2(&ki, &hs, m2, &si) == QN_HS_ERR_STATE, "replayed M2 rejected");

	/* M2 for another PSK */
	struct qn_peer_keys ky;
	uint64_t lasty = 0;
	derive(&ky, 0x43);
	qn_hs_create_m1(&ki, &hs, 900, m1);
	struct qn_hs_initiator hx;
	qn_hs_create_m1(&ky, &hx, 900, m1);
	CHECK(qn_hs_consume_m1_create_m2(&ky, m1, &lasty, 9, m2, &sr) == QN_HS_OK, "other pair ok");
	m2[QN_M2_OFF_IDXI] = (uint8_t)hs.idx_i; m2[QN_M2_OFF_IDXI + 1] = (uint8_t)(hs.idx_i >> 8);
	m2[QN_M2_OFF_IDXI + 2] = (uint8_t)(hs.idx_i >> 16); m2[QN_M2_OFF_IDXI + 3] = (uint8_t)(hs.idx_i >> 24);
	CHECK(qn_hs_consume_m2(&ki, &hs, m2, &si) == QN_HS_ERR_AUTH, "M2 under another PSK rejected");
}

static void test_cookie(void)
{
	struct qn_peer_keys k;
	struct qn_cookie_checker c = { 0 };
	uint8_t addr[6] = { 127, 0, 0, 1, 0x1f, 0x90 }, addr2[6] = { 127, 0, 0, 2, 0x1f, 0x90 };
	uint8_t ck1[16], ck2[16], ck3[16], mac1[16], cr[QN_CR_LEN], got[16];
	uint32_t idx;

	printf("cookie\n");
	derive(&k, 0x42);
	qn_cookie_compute(&c, addr, 6, 10, ck1);
	qn_cookie_compute(&c, addr, 6, 11, ck2);
	qn_cookie_compute(&c, addr2, 6, 12, ck3);
	CHECK(memcmp(ck1, ck2, 16) == 0 && memcmp(ck1, ck3, 16) != 0, "cookie bound to address");

	memset(mac1, 0xaa, sizeof(mac1));
	CHECK(qn_cookie_reply_build(cr, 0xdeadbeef, ck1, k.cookie_key, mac1) == 53, "reply 53 B");
	CHECK(qn_cookie_reply_open(got, &idx, cr, sizeof(cr), k.cookie_key, mac1) == 0 &&
	      memcmp(got, ck1, 16) == 0 && idx == 0xdeadbeef, "reply opens with K_cookie");
	mac1[0] ^= 1;
	CHECK(qn_cookie_reply_open(got, &idx, cr, sizeof(cr), k.cookie_key, mac1) != 0,
	      "reply bound to MAC1 (AD)");

	/* MAC2 on fragments */
	uint8_t m1[QN_M1_LEN] = { 0 }, f[QN_FRAG_MAX_LEN];
	struct qn_frag_view v;
	size_t fl = qn_frag_build(f, m1, QN_M1_LEN, 0, 1, k.pid, k.mac1_i, ck1);
	CHECK(fl == 857 && qn_frag_parse(&v, f, fl) == 0 && qn_frag_mac1_ok(&v, f, k.mac1_i) &&
	      qn_frag_mac2_ok(&v, f, ck1), "fragment with MAC2 = 857 B, MAC1 and MAC2 valid");
	CHECK(!qn_frag_mac2_ok(&v, f, ck3), "MAC2 from another address rejected");
}

static void test_flood(void)
{
	struct qn_peer_keys k;
	static struct qn_peer p;

	printf("flood limit (%llu M1/s per peer)\n", (unsigned long long)QN_INITIATIONS_PER_SECOND);
	derive(&k, 0x42);
	qn_peer_init(&p, &k);
	CHECK(!qn_peer_m1_flood(&p, 5), "first M1 accepted");
	p.last_m1_ns = 1000000000ULL;
	CHECK(qn_peer_m1_flood(&p, 1000000000ULL + 10000000ULL), "M1 10 ms later dropped");
	CHECK(!qn_peer_m1_flood(&p, 1000000000ULL + 20000000ULL), "M1 20 ms later accepted");
	CHECK(QN_REKEY_ATTEMPTS == 18, "18 handshake attempts (Rekey-Attempt-Time 90 s)");
}

/* Memory-only replay state: last ts per peer + 30 s window */
static void test_ts_window(void)
{
	struct qn_peer_keys k;
	struct qn_hs_initiator hs;
	struct qn_session s;
	uint8_t m1[QN_M1_LEN], m2[QN_M2_LEN];
	const uint64_t now = 1765290000ULL * QN_NS_PER_SEC, w = QN_TS_WINDOW_S * QN_NS_PER_SEC;
	uint64_t last = 0;

	printf("replay state in memory, 30 s window\n");
	derive(&k, 0x55);
#define TRY(ts, t_now) (qn_hs_create_m1(&k, &hs, (ts), m1) == QN_HS_OK ? \
	qn_hs_consume_m1_fresh(&k, m1, &last, (t_now), 1, m2, &s) : -100)
	CHECK(TRY(now - w - 1, now) == QN_HS_ERR_REPLAY && last == 0,
	      "M1 more than 30 s old rejected");
	CHECK(TRY(now + w + 1, now) == QN_HS_ERR_CLOCK && last == 0,
	      "M1 more than 30 s ahead rejected, ts not recorded");
	CHECK(TRY(now - 1000, now) == QN_HS_OK && last == now - 1000, "M1 inside the window accepted");
	CHECK(qn_hs_consume_m1_fresh(&k, m1, &last, now + 1, 1, m2, &s) == QN_HS_ERR_REPLAY,
	      "same M1 replayed while running: rejected");
	/* Restart: memory lost (last = 0); an M1 recorded > 30 s before is refused */
	last = 0;
	CHECK(qn_hs_consume_m1_fresh(&k, m1, &last, now + w + 1000, 1, m2, &s) == QN_HS_ERR_REPLAY &&
	      last == 0, "after a restart: M1 recorded more than 30 s earlier rejected");
	CHECK(TRY(now + w + 2000, now + w + 2000) == QN_HS_OK, "after a restart: fresh M1 accepted");
#undef TRY
	qn_session_clear(&s);
	qn_hs_initiator_clear(&hs);
}

/* ── PSK holder (TPM stand-in): call count, RAM compromise, failure ── */
static unsigned g_holder_calls;
static int g_holder_fail;

static int counting_hmac(const struct qn_auth *a, uint8_t out[QN_HASH_LEN],
                         const uint8_t *msg, size_t len)
{
	g_holder_calls++;
	if (g_holder_fail)
		return QN_AUTH_ERR_IO;
	qn_hmac(out, a->key, QN_PSK_LEN, msg, len);
	return QN_AUTH_OK;
}

static void test_auth_holder(void)
{
	static const char name[] = QN_PROTOCOL_NAME;
	uint8_t psk[QN_PSK_LEN], ck0[QN_HASH_LEN], ref[QN_HASH_LEN];
	struct qn_auth a;
	struct qn_peer_keys ki, kr, kstolen;
	struct qn_hs_initiator hs;
	struct qn_session si, sr;
	uint8_t m1[QN_M1_LEN], m2[QN_M2_LEN];
	uint64_t last = 0;

	printf("PSK holder\n");
	memset(psk, 0x42, sizeof(psk));

	/* ck_s = HMAC(psk, SHA384(protocol name)) */
	qn_hash(ck0, (const uint8_t *)name, sizeof(name) - 1);
	qn_hmac(ref, psk, QN_PSK_LEN, ck0, QN_HASH_LEN);
	derive(&kr, 0x42);
	CHECK(memcmp(kr.ck_s, ref, QN_HASH_LEN) == 0, "ck_s = HMAC(psk, ck0)");

	/* Holder called once at start-up, once per M1 on each side */
	qn_auth_soft_init(&a, psk);
	a.hmac = counting_hmac;
	g_holder_calls = 0;
	CHECK(qn_peer_keys_derive_auth(&ki, &a) == QN_AUTH_OK && g_holder_calls == 1,
	      "holder: 1 call at start-up");
	CHECK(memcmp(ki.pid, kr.pid, QN_PID_LEN) == 0, "holder and software agree");
	g_holder_calls = 0;
	qn_hs_create_m1(&ki, &hs, 100, m1);
	CHECK(g_holder_calls == 1, "holder: 1 call per M1");
	CHECK(qn_hs_consume_m1_create_m2(&kr, m1, &last, 1, m2, &sr) == QN_HS_OK &&
	      qn_hs_consume_m2(&ki, &hs, m2, &si) == QN_HS_OK &&
	      memcmp(si.send_key, sr.recv_key, QN_KEY_LEN) == 0,
	      "handshake through the holder");
	CHECK(g_holder_calls == 1, "holder: no call for M2");

	/* RAM compromise: ck_s, pid, MAC1 keys copied, PSK still in the TPM */
	kstolen = ki;
	memset(kstolen.auth.key, 0x99, QN_PSK_LEN);   /* attacker's guess */
	qn_hs_create_m1(&kstolen, &hs, 200, m1);
	CHECK(memcmp(m1 + QN_M1_OFF_PID, kr.pid, QN_PID_LEN) == 0, "stolen RAM: pid still valid");
	CHECK(qn_hs_consume_m1_create_m2(&kr, m1, &last, 2, m2, &sr) == QN_HS_ERR_AUTH,
	      "stolen RAM without PSK: M1 rejected");
	CHECK(last == 100, "rejected M1 does not advance the timestamp");

	/* RAM dump during a handshake: ck_s, h_p and ck_1 (hence t) of that M1 leak.
	 * Forging an M1 with the same idx_I / ek_e and a later timestamp fails:
	 * t is bound to ts, so the responder derives another ck_1. */
	{
		uint64_t last2 = 0;
		uint8_t h2[QN_HASH_LEN], h3[QN_HASH_LEN], pad[QN_TS_LEN], tsb[QN_TS_LEN];
		uint8_t ka[QN_KEY_LEN], idxb[4];

		CHECK(qn_hs_create_m1(&ki, &hs, 1000, m1) == QN_HS_OK, "honest M1 (ts 1000)");
		memcpy(h2, ki.h_p, QN_HASH_LEN);
		qn_put_le32(idxb, hs.idx_i);
		qn_mix_hash(h2, idxb, 4);
		qn_mix_hash(h2, m1 + QN_M1_OFF_EK, QN_EK_LEN);
		qn_expand_label(pad, QN_TS_LEN, ki.ck_s, QN_HASH_LEN, "m1 ts", h2, QN_HASH_LEN);
		qn_put_le64(tsb, 5000);                         /* attacker's later timestamp */
		for (unsigned i = 0; i < QN_TS_LEN; i++)
			m1[QN_M1_OFF_TS + i] = tsb[i] ^ pad[i];
		memcpy(h3, h2, QN_HASH_LEN);
		qn_mix_hash(h3, m1 + QN_M1_OFF_TS, QN_TS_LEN);
		qn_expand_label(ka, QN_KEY_LEN, hs.ck /* leaked ck_1 */, QN_HASH_LEN, "m1 auth",
		                h3, QN_HASH_LEN);
		qn_mac32(m1 + QN_M1_OFF_TAG, ka, QN_KEY_LEN, h3, QN_HASH_LEN);
		CHECK(qn_hs_consume_m1_create_m2(&kr, m1, &last2, 3, m2, &sr) == QN_HS_ERR_AUTH,
		      "leaked t: M1 with another timestamp rejected");
		CHECK(last2 == 0, "leaked t: timestamp not advanced");
	}

	/* Holder failure (TPM error): no M1, no pending state */
	g_holder_fail = 1;
	CHECK(qn_hs_create_m1(&ki, &hs, 300, m1) == QN_HS_ERR_AUTHDEV && !hs.pending,
	      "holder failure: M1 not built");
	g_holder_fail = 0;

	qn_auth_clear(&a);
	qn_auth_clear(&ki.auth);
	qn_memzero(psk, sizeof(psk));
}

static void test_psk_binding_and_limits(void)
{
	uint8_t master[QN_MASTER_LEN], sid1[QN_SERVER_ID_LEN], sid2[QN_SERVER_ID_LEN];
	uint8_t cid[QN_CLIENT_ID_LEN];
	uint8_t p1[QN_PSK_LEN], p2[QN_PSK_LEN], p3[QN_PSK_LEN];

	printf("PSK binding (ServerID, KeyGen) & CFRG AEAD limits\n");
	memset(master, 0x11, sizeof(master));
	memset(sid1, 0xaa, sizeof(sid1));
	memset(sid2, 0xbb, sizeof(sid2));
	memset(cid, 0x22, sizeof(cid));

	CHECK(qn_psk_for_client(p1, master, sid1, cid, 0) != 0, "KeyGen = 0 rejected");
	CHECK(qn_psk_for_client(p1, master, sid1, cid, 1) == 0 &&
	      qn_psk_for_client(p2, master, sid1, cid, 2) == 0 &&
	      memcmp(p1, p2, QN_PSK_LEN) != 0, "KeyGen rotation yields distinct PSK");
	CHECK(qn_psk_for_client(p3, master, sid2, cid, 1) == 0 &&
	      memcmp(p1, p3, QN_PSK_LEN) != 0, "ServerID separation yields distinct PSK");

	/* CFRG AEAD decryption-failure limit invalidates session */
	struct qn_peer_keys ki, kr;
	struct qn_hs_initiator hs;
	struct qn_session si, sr;
	uint64_t last = 0;
	uint8_t pkt[64], out[64];
	derive(&ki, 0x77);
	derive(&kr, 0x77);
	CHECK(run_handshake(&ki, &kr, &hs, &last, 1000, &si, &sr) == QN_HS_OK, "session for limit test");
	size_t pl = qn_transport_seal(&si, (const uint8_t *)"hi", 2, pkt, sizeof(pkt));
	sr.decrypt_failures = QN_MAX_DECRYPT_FAILURES - 1;
	pkt[pl - 1] ^= 1;
	CHECK(qn_transport_open(&sr, pkt, pl, out, sizeof(out)) < 0 && !sr.active,
	      "reaching QN_MAX_DECRYPT_FAILURES deactivates session");
	pkt[pl - 1] ^= 1;
	CHECK(qn_transport_open(&sr, pkt, pl, out, sizeof(out)) < 0,
	      "valid packet rejected after failure limit");
}

int main(void)
{
	if (qn_crypto_init() != 0) {
		fprintf(stderr, "crypto init failed\n");
		return 1;
	}
	test_sizes();
	test_chacha_kat();
	test_expand_label();
	test_handshake_ok();
	test_rejections();
	test_cookie();
	test_flood();
	test_ts_window();
	test_auth_holder();
	test_psk_binding_and_limits();
	printf("\n%d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
