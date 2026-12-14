/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_handshake.c — Rempart2 handshake, see docs/REMPART2_HANDSHAKE.md §4-§5.
 *
 * Transcript and chaining key:
 *   h : h_p -> idx_I -> ek_e -> ts_enc -> tag -> idx_R -> ct -> c_conf
 *   ck:   ck_1 = Extract(ck_s, t) --------------------- Extract(ss) --> ms
 *   ts_enc = le64(ts) XOR ExpandLabel(ck_s, "m1 ts", h2, 8)
 *   t      = HMAC(psk, "rp2 m1 auth" || h2 || le64(ts))   (PSK holder)
 *   tag    = HMAC-SHA384(ExpandLabel(ck_1, "m1 auth", h3, 32), h3)[0..32)
 *   c_conf = HMAC-SHA384(ExpandLabel(ck,   "m2 conf", h6, 32), h6)[0..32)
 *   with h2 = transcript after ek_e, h3 = MixHash(h2, ts_enc).
 * t is bound to (idx_I, ek_e, ts): a t leaked from RAM authenticates no other
 * M1, the timestamp being accepted only once.
 */
#include "protocol/qn_handshake.h"
#include "core/qn_peer.h"
#include "util/qn_util.h"

#include <string.h>

void qn_hs_initiator_clear(struct qn_hs_initiator *st)
{
	qn_memzero(st, sizeof(*st));
}

static void mix_le32(uint8_t h[QN_HASH_LEN], uint32_t v)
{
	uint8_t b[4];
	qn_put_le32(b, v);
	qn_mix_hash(h, b, sizeof(b));
}

/* ck_1 = HKDF-Extract(ck_s, t), t = HMAC(psk, "rp2 m1 auth" || h2 || le64(ts)).
 * Returns QN_HS_ERR_AUTHDEV if the PSK holder (TPM) fails. */
static int mix_auth(const struct qn_peer_keys *k, const uint8_t h2[QN_HASH_LEN],
                    const uint8_t ts[QN_TS_LEN], uint8_t ck[QN_HASH_LEN])
{
	static const char label[] = QN_M1_AUTH_LABEL;
	uint8_t msg[sizeof(label) - 1 + QN_HASH_LEN + QN_TS_LEN];
	uint8_t t[QN_HASH_LEN];
	int rc = QN_HS_ERR_AUTHDEV;

	memcpy(msg, label, sizeof(label) - 1);
	memcpy(msg + sizeof(label) - 1, h2, QN_HASH_LEN);
	memcpy(msg + sizeof(label) - 1 + QN_HASH_LEN, ts, QN_TS_LEN);
	if (k->auth.hmac == NULL || k->auth.hmac(&k->auth, t, msg, sizeof(msg)) != QN_AUTH_OK)
		goto out;
	qn_hkdf_extract(ck, k->ck_s, QN_HASH_LEN, t, QN_HASH_LEN);
	rc = QN_HS_OK;
out:
	qn_memzero(t, sizeof(t));
	qn_memzero(msg, sizeof(msg));
	return rc;
}

/* ts_enc = ts XOR ExpandLabel(ck_s, "m1 ts", h2, 8): hides the clock from the network */
static int ts_mask(const struct qn_peer_keys *k, const uint8_t h2[QN_HASH_LEN],
                   const uint8_t in[QN_TS_LEN], uint8_t out[QN_TS_LEN])
{
	uint8_t pad[QN_TS_LEN];
	if (qn_expand_label(pad, QN_TS_LEN, k->ck_s, QN_HASH_LEN, "m1 ts", h2, QN_HASH_LEN))
		return -1;
	for (unsigned i = 0; i < QN_TS_LEN; i++)
		out[i] = in[i] ^ pad[i];
	qn_memzero(pad, sizeof(pad));
	return 0;
}

/* ms -> per-direction key/iv (TLS 1.3 style traffic secrets) */
static int derive_session(struct qn_session *s, const uint8_t ms[QN_HASH_LEN], bool initiator)
{
	uint8_t ats_i[QN_HASH_LEN], ats_r[QN_HASH_LEN];
	uint8_t ki[QN_KEY_LEN], ivi[QN_NONCE_LEN], kr[QN_KEY_LEN], ivr[QN_NONCE_LEN];
	int rc = 0;

	rc |= qn_expand_label(ats_i, QN_HASH_LEN, ms, QN_HASH_LEN, "i traffic", NULL, 0);
	rc |= qn_expand_label(ats_r, QN_HASH_LEN, ms, QN_HASH_LEN, "r traffic", NULL, 0);
	rc |= qn_expand_label(ki,  QN_KEY_LEN,   ats_i, QN_HASH_LEN, "key", NULL, 0);
	rc |= qn_expand_label(ivi, QN_NONCE_LEN, ats_i, QN_HASH_LEN, "iv",  NULL, 0);
	rc |= qn_expand_label(kr,  QN_KEY_LEN,   ats_r, QN_HASH_LEN, "key", NULL, 0);
	rc |= qn_expand_label(ivr, QN_NONCE_LEN, ats_r, QN_HASH_LEN, "iv",  NULL, 0);

	if (rc == 0) {
		memcpy(s->send_key, initiator ? ki : kr, QN_KEY_LEN);
		memcpy(s->send_iv,  initiator ? ivi : ivr, QN_NONCE_LEN);
		memcpy(s->recv_key, initiator ? kr : ki, QN_KEY_LEN);
		memcpy(s->recv_iv,  initiator ? ivr : ivi, QN_NONCE_LEN);
	}

	qn_memzero(ats_i, sizeof(ats_i)); qn_memzero(ats_r, sizeof(ats_r));
	qn_memzero(ki, sizeof(ki)); qn_memzero(ivi, sizeof(ivi));
	qn_memzero(kr, sizeof(kr)); qn_memzero(ivr, sizeof(ivr));
	return rc ? -1 : 0;
}

/* ═══════════════════════════ M1 (initiator) ═══════════════════════════ */

int qn_hs_create_m1(const struct qn_peer_keys *k, struct qn_hs_initiator *st,
                    uint64_t ts_ns, uint8_t m1[QN_M1_LEN])
{
	uint8_t ek[QN_EK_LEN];
	uint8_t k_auth[QN_KEY_LEN];
	uint8_t ts[QN_TS_LEN];
	int rc = QN_HS_ERR_CRYPTO;

	qn_hs_initiator_clear(st);

	/* 1. idx_I (random, chosen by the caller-visible state) */
	qn_random((uint8_t *)&st->idx_i, sizeof(st->idx_i));

	/* 2. ephemeral ML-KEM-1024 key pair */
	if (qn_kem_keygen(ek, st->dk) != 0)
		goto out;

	/* 3. h <- h_p */
	memcpy(st->h, k->h_p, QN_HASH_LEN);

	/* 4-5. MixHash(idx_I), MixHash(ek_e) */
	mix_le32(st->h, st->idx_i);
	qn_mix_hash(st->h, ek, QN_EK_LEN);

	/* 6. ck <- Extract(ck_s, t), t = HMAC(psk, label || h2 || ts) from the PSK holder (TPM) */
	qn_put_le64(ts, ts_ns);
	rc = mix_auth(k, st->h, ts, st->ck);
	if (rc != QN_HS_OK)
		goto out;
	rc = QN_HS_ERR_CRYPTO;

	/* 7. ts_enc = ts XOR EL(ck_s, "m1 ts", h2, 8) ; MixHash(ts_enc) */
	m1[QN_M1_OFF_TYPE] = QN_TYPE_M1;
	qn_put_le32(m1 + QN_M1_OFF_IDX, st->idx_i);
	memcpy(m1 + QN_M1_OFF_PID, k->pid, QN_PID_LEN);
	memcpy(m1 + QN_M1_OFF_EK, ek, QN_EK_LEN);
	if (ts_mask(k, st->h, ts, m1 + QN_M1_OFF_TS))
		goto out;
	qn_mix_hash(st->h, m1 + QN_M1_OFF_TS, QN_TS_LEN);

	/* 8. tag = HMAC-SHA384(EL(ck, "m1 auth", h3, 32), h3)[0..32) ; MixHash(tag) */
	if (qn_expand_label(k_auth, QN_KEY_LEN, st->ck, QN_HASH_LEN, "m1 auth", st->h, QN_HASH_LEN))
		goto out;
	qn_mac32(m1 + QN_M1_OFF_TAG, k_auth, QN_KEY_LEN, st->h, QN_HASH_LEN);
	qn_mix_hash(st->h, m1 + QN_M1_OFF_TAG, QN_HS_MAC_LEN);

	st->pending = true;
	st->sent_ns = qn_now_mono_ns();
	rc = QN_HS_OK;
out:
	qn_memzero(k_auth, sizeof(k_auth));
	qn_memzero(ts, sizeof(ts));
	if (rc != QN_HS_OK)
		qn_hs_initiator_clear(st);
	return rc;
}

/* ═════════════════════ M1 -> M2 (responder, no state kept in between) ═════════════════════ */

static int consume_m1_create_m2(const struct qn_peer_keys *k, const uint8_t m1[QN_M1_LEN],
                                uint64_t *last_ts, uint64_t max_ts, uint32_t idx_r,
                                uint8_t m2[QN_M2_LEN], struct qn_session *out)
{
	uint8_t ck[QN_HASH_LEN], h[QN_HASH_LEN];
	uint8_t k_auth[QN_KEY_LEN], k_conf[QN_KEY_LEN];
	uint8_t expected[QN_HS_MAC_LEN];
	uint8_t ts[QN_TS_LEN];
	uint8_t ss[QN_SS_LEN];
	uint8_t ms[QN_HASH_LEN];
	const uint8_t *ek = m1 + QN_M1_OFF_EK;
	uint32_t idx_i;
	int rc;

	if (m1[QN_M1_OFF_TYPE] != QN_TYPE_M1 ||
	    memcmp(m1 + QN_M1_OFF_PID, k->pid, QN_PID_LEN) != 0)   /* pid is public */
		return QN_HS_ERR_FORMAT;

	/* FIPS 203 §7.2: encapsulation key modulus check before any use */
	if (qn_kem_check_ek(ek) != 0)
		return QN_HS_ERR_EK;

	idx_i = qn_get_le32(m1 + QN_M1_OFF_IDX);

	memcpy(h, k->h_p, QN_HASH_LEN);
	mix_le32(h, idx_i);
	qn_mix_hash(h, ek, QN_EK_LEN);

	rc = QN_HS_ERR_CRYPTO;
	if (ts_mask(k, h, m1 + QN_M1_OFF_TS, ts))
		goto out;
	rc = mix_auth(k, h, ts, ck);
	if (rc != QN_HS_OK)
		goto out;
	qn_mix_hash(h, m1 + QN_M1_OFF_TS, QN_TS_LEN);

	rc = QN_HS_ERR_CRYPTO;
	if (qn_expand_label(k_auth, QN_KEY_LEN, ck, QN_HASH_LEN, "m1 auth", h, QN_HASH_LEN))
		goto out;
	qn_mac32(expected, k_auth, QN_KEY_LEN, h, QN_HASH_LEN);
	rc = QN_HS_ERR_AUTH;
	if (!qn_ct_equal(expected, m1 + QN_M1_OFF_TAG, QN_HS_MAC_LEN))
		goto out;

	/* Anti-replay & freshness window (checked BEFORE ML-KEM.Encaps) */
	uint64_t ts_ns = qn_get_le64(ts);
	rc = QN_HS_ERR_REPLAY;
	if (ts_ns <= *last_ts)
		goto out;
	rc = QN_HS_ERR_CLOCK;
	if (max_ts && ts_ns > max_ts)
		goto out;

	qn_mix_hash(h, m1 + QN_M1_OFF_TAG, QN_HS_MAC_LEN);

	/* ── M2 ── */
	mix_le32(h, idx_r);

	rc = QN_HS_ERR_CRYPTO;
	if (qn_kem_encaps(m2 + QN_M2_OFF_CT, ss, ek) != 0)
		goto out;
	qn_mix_hash(h, m2 + QN_M2_OFF_CT, QN_CT_LEN);
	qn_hkdf_extract(ck, ck, QN_HASH_LEN, ss, QN_SS_LEN);       /* MixKey(ss) */

	if (qn_expand_label(k_conf, QN_KEY_LEN, ck, QN_HASH_LEN, "m2 conf", h, QN_HASH_LEN))
		goto out;

	m2[QN_M2_OFF_TYPE] = QN_TYPE_M2;
	qn_put_le32(m2 + QN_M2_OFF_IDXR, idx_r);
	qn_put_le32(m2 + QN_M2_OFF_IDXI, idx_i);
	qn_mac32(m2 + QN_M2_OFF_CONF, k_conf, QN_KEY_LEN, h, QN_HASH_LEN);
	qn_mix_hash(h, m2 + QN_M2_OFF_CONF, QN_HS_MAC_LEN);

	if (qn_expand_label(ms, QN_HASH_LEN, ck, QN_HASH_LEN, "master", h, QN_HASH_LEN))
		goto out;

	qn_session_clear(out);
	if (derive_session(out, ms, false) != 0)
		goto out;
	out->active = true;
	out->is_initiator = false;
	out->confirmed = false;
	out->local_idx = idx_r;
	out->remote_idx = idx_i;
	out->created_ns = qn_now_mono_ns();

	*last_ts = ts_ns;   /* commit only once M2 is fully built */
	rc = QN_HS_OK;
out:
	qn_memzero(ck, sizeof(ck)); qn_memzero(h, sizeof(h));
	qn_memzero(k_auth, sizeof(k_auth)); qn_memzero(k_conf, sizeof(k_conf));
	qn_memzero(expected, sizeof(expected));
	qn_memzero(ts, sizeof(ts)); qn_memzero(ss, sizeof(ss)); qn_memzero(ms, sizeof(ms));
	if (rc != QN_HS_OK)
		qn_memzero(m2, QN_M2_LEN);
	return rc;
}

int qn_hs_consume_m1_create_m2(const struct qn_peer_keys *k, const uint8_t m1[QN_M1_LEN],
                               uint64_t *last_ts, uint32_t idx_r,
                               uint8_t m2[QN_M2_LEN], struct qn_session *out)
{
	return consume_m1_create_m2(k, m1, last_ts, 0, idx_r, m2, out);
}

/* ═══════════════════════════ M2 (initiator) ═══════════════════════════ */

int qn_hs_consume_m2(const struct qn_peer_keys *k, struct qn_hs_initiator *st,
                     const uint8_t m2[QN_M2_LEN], struct qn_session *out)
{
	uint8_t ck[QN_HASH_LEN], h[QN_HASH_LEN];
	uint8_t ss[QN_SS_LEN], k_conf[QN_KEY_LEN], ms[QN_HASH_LEN];
	uint8_t expected[QN_HS_MAC_LEN];
	int rc;

	(void)k;
	if (!st->pending)
		return QN_HS_ERR_STATE;
	if (m2[QN_M2_OFF_TYPE] != QN_TYPE_M2 ||
	    qn_get_le32(m2 + QN_M2_OFF_IDXI) != st->idx_i)
		return QN_HS_ERR_FORMAT;

	uint32_t idx_r = qn_get_le32(m2 + QN_M2_OFF_IDXR);

	/* Work on copies: a forged M2 must not destroy the pending state */
	memcpy(ck, st->ck, QN_HASH_LEN);
	memcpy(h, st->h, QN_HASH_LEN);

	mix_le32(h, idx_r);

	rc = QN_HS_ERR_CRYPTO;
	if (qn_kem_decaps(ss, m2 + QN_M2_OFF_CT, st->dk) != 0)  /* implicit rejection */
		goto out;
	qn_mix_hash(h, m2 + QN_M2_OFF_CT, QN_CT_LEN);
	qn_hkdf_extract(ck, ck, QN_HASH_LEN, ss, QN_SS_LEN);

	if (qn_expand_label(k_conf, QN_KEY_LEN, ck, QN_HASH_LEN, "m2 conf", h, QN_HASH_LEN))
		goto out;

	qn_mac32(expected, k_conf, QN_KEY_LEN, h, QN_HASH_LEN);
	rc = QN_HS_ERR_AUTH;
	if (!qn_ct_equal(expected, m2 + QN_M2_OFF_CONF, QN_HS_MAC_LEN))
		goto out;
	qn_mix_hash(h, m2 + QN_M2_OFF_CONF, QN_HS_MAC_LEN);

	rc = QN_HS_ERR_CRYPTO;
	if (qn_expand_label(ms, QN_HASH_LEN, ck, QN_HASH_LEN, "master", h, QN_HASH_LEN))
		goto out;

	qn_session_clear(out);
	if (derive_session(out, ms, true) != 0)
		goto out;
	out->active = true;
	out->is_initiator = true;
	out->confirmed = true;   /* c_conf proved R holds the PSK and the same ss */
	out->local_idx = st->idx_i;
	out->remote_idx = idx_r;
	out->created_ns = qn_now_mono_ns();

	qn_hs_initiator_clear(st);  /* erases dk_e: forward secrecy */
	rc = QN_HS_OK;
out:
	qn_memzero(ck, sizeof(ck)); qn_memzero(h, sizeof(h));
	qn_memzero(ss, sizeof(ss)); qn_memzero(k_conf, sizeof(k_conf));
	qn_memzero(expected, sizeof(expected)); qn_memzero(ms, sizeof(ms));
	return rc;
}

int qn_hs_consume_m1_fresh(const struct qn_peer_keys *k, const uint8_t m1[QN_M1_LEN],
                           uint64_t *last_ts, uint64_t now_rt, uint32_t idx_r,
                           uint8_t m2[QN_M2_LEN], struct qn_session *out)
{
	const uint64_t w = QN_TS_WINDOW_S * QN_NS_PER_SEC;
	uint64_t floor = now_rt > w ? now_rt - w : 0;
	uint64_t max_ts = (UINT64_MAX - now_rt >= w) ? now_rt + w : UINT64_MAX;
	uint64_t lt = *last_ts > floor ? *last_ts : floor;

	int rc = consume_m1_create_m2(k, m1, &lt, max_ts, idx_r, m2, out);
	if (rc != QN_HS_OK)
		return rc;
	*last_ts = lt;
	return QN_HS_OK;
}

const char *qn_hs_strerror(int rc)
{
	switch (rc) {
	case QN_HS_OK:         return "ok";
	case QN_HS_ERR_FORMAT: return "format";
	case QN_HS_ERR_EK:     return "invalid ML-KEM encapsulation key";
	case QN_HS_ERR_AUTH:   return "authentication failed";
	case QN_HS_ERR_REPLAY: return "replayed or stale timestamp (older than the last one or than 30 s)";
	case QN_HS_ERR_CLOCK:  return "timestamp more than 30 s ahead (client clock?)";
	case QN_HS_ERR_CRYPTO: return "crypto failure";
	case QN_HS_ERR_STATE:  return "no handshake pending";
	case QN_HS_ERR_AUTHDEV: return "PSK holder failure";
	default:               return "unknown";
	}
}
