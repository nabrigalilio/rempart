/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_handshake.h — Rempart2 handshake (M1 / M2).
 *
 *   M1  I -> R : type, idx_I, pid, ek_e, ts_enc, tag = HMAC(k_auth, h3)  1,621 B
 *   M2  R -> I : type, idx_R, idx_I, ct = Encaps(ek_e), c_conf = HMAC    1,609 B
 *
 * Only asymmetric operation: one ephemeral ML-KEM-1024 (KeyGen + Decaps on I,
 * Encaps on R). Authentication: per-client PSK held by the TPM on I, used for
 * every M1 through t = HMAC(psk, "rp2 m1 auth" || h).
 */
#ifndef QN_HANDSHAKE_H
#define QN_HANDSHAKE_H

#include <stdbool.h>
#include <stdint.h>

#include "core/qn_session.h"
#include "protocol/qn_wire.h"

struct qn_peer_keys;

/* Initiator state between M1 and M2 */
struct qn_hs_initiator {
	bool     pending;
	uint32_t idx_i;
	uint8_t  dk[QN_DK_LEN];      /* ephemeral ML-KEM-1024 decapsulation key */
	uint8_t  ck[QN_HASH_LEN];
	uint8_t  h[QN_HASH_LEN];
	uint64_t sent_ns;            /* monotonic */
};

enum qn_hs_result {
	QN_HS_OK = 0,
	QN_HS_ERR_FORMAT  = -1,      /* wrong type/length/pid/idx */
	QN_HS_ERR_EK      = -2,      /* FIPS 203 §7.2 check failed */
	QN_HS_ERR_AUTH    = -3,      /* AEAD (c_ts or c_conf) failed */
	QN_HS_ERR_REPLAY  = -4,      /* ts <= last accepted ts */
	QN_HS_ERR_CRYPTO  = -5,      /* primitive failure */
	QN_HS_ERR_STATE   = -6,      /* no handshake pending */
	QN_HS_ERR_AUTHDEV = -7,      /* PSK holder failed to compute t */
	QN_HS_ERR_CLOCK   = -8,      /* ts more than QN_TS_WINDOW_S ahead of the responder */
};

void qn_hs_initiator_clear(struct qn_hs_initiator *st);

/* Initiator: build M1. ts_ns = wall-clock timestamp (le64 ns). */
int qn_hs_create_m1(const struct qn_peer_keys *k, struct qn_hs_initiator *st,
                    uint64_t ts_ns, uint8_t m1[QN_M1_LEN]);

/* Responder: verify M1 (pid, ek, c_ts, ts > *last_ts), build M2 and the
 * pending session. On success *last_ts is advanced. idx_r = fresh local index. */
int qn_hs_consume_m1_create_m2(const struct qn_peer_keys *k, const uint8_t m1[QN_M1_LEN],
                               uint64_t *last_ts, uint32_t idx_r,
                               uint8_t m2[QN_M2_LEN], struct qn_session *out);

/* Initiator: verify M2 (idx_I, Decaps, c_conf), derive the session.
 * The handshake state is erased on success. */
int qn_hs_consume_m2(const struct qn_peer_keys *k, struct qn_hs_initiator *st,
                     const uint8_t m2[QN_M2_LEN], struct qn_session *out);

/* Responder with memory-only replay state: same as above, with the freshness
 * window. Accepts ts only in (max(*last_ts, now_rt - W), now_rt + W],
 * W = QN_TS_WINDOW_S, now_rt = responder wall clock (ns). An M1 recorded before
 * a restart is older than start - W: rejected without any state on disk. */
int qn_hs_consume_m1_fresh(const struct qn_peer_keys *k, const uint8_t m1[QN_M1_LEN],
                           uint64_t *last_ts, uint64_t now_rt, uint32_t idx_r,
                           uint8_t m2[QN_M2_LEN], struct qn_session *out);

const char *qn_hs_strerror(int rc);

#endif /* QN_HANDSHAKE_H */
