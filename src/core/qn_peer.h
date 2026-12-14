/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_peer.h — Per-peer state: PSK-derived keys, handshake and sessions.
 */
#ifndef QN_PEER_H
#define QN_PEER_H

#include <stdbool.h>
#include <stdint.h>

#include "core/qn_auth.h"
#include "core/qn_session.h"
#include "protocol/qn_fragment.h"
#include "protocol/qn_handshake.h"

/* Derived once at start-up through the PSK holder (auth), which stays attached:
 * the PSK itself never leaves it (TPM) and is needed again for every M1.
 *   ck0  = SHA384(protocol name)              h0 = SHA384(ck0 || prologue)
 *   ck_s = HMAC(psk, ck0)                     h_p = SHA384(h0 || pid)
 *   pid, K_mac1_I, K_mac1_R, K_cookie = ExpandLabel(ck_s, label, "", L)
 * ck_s and the keys above only filter traffic (anti-DoS): authentication comes
 * from t = HMAC(psk, "rp2 m1 auth" || h), recomputed for each handshake. */
struct qn_peer_keys {
	struct qn_auth auth;
	uint8_t ck_s[QN_HASH_LEN];
	uint8_t h_p[QN_HASH_LEN];
	uint8_t pid[QN_PID_LEN];
	uint8_t mac1_i[QN_KEY_LEN];   /* MAC1 of fragments I -> R */
	uint8_t mac1_r[QN_KEY_LEN];   /* MAC1 of fragments R -> I */
	uint8_t cookie_key[QN_KEY_LEN];
};

struct qn_peer {
	struct qn_peer_keys keys;

	/* Initiator role */
	struct qn_hs_initiator hs;
	uint8_t  cookie[QN_COOKIE_LEN];
	uint64_t cookie_birth_ns;      /* 0 = no cookie */
	uint8_t  last_frag0_mac1[QN_MAC_LEN];

	/* Responder role */
	uint64_t last_ts;              /* greatest accepted M1 timestamp */
	uint64_t last_m1_ns;           /* monotonic time of the last accepted M1 */
	struct qn_reasm reasm;

	/* Sessions (both roles) */
	struct qn_session pending;     /* responder: awaiting I's first packet */
	struct qn_session current;
	struct qn_session previous;
};

/* Derive keys through a PSK holder (copied into k). Returns enum qn_auth_rc. */
int  qn_peer_keys_derive_auth(struct qn_peer_keys *k, const struct qn_auth *a);
/* Software holder. The caller must erase psk afterwards. */
int  qn_peer_keys_derive(struct qn_peer_keys *k, const uint8_t psk[QN_PSK_LEN]);
void qn_peer_init(struct qn_peer *p, const struct qn_peer_keys *k);
void qn_peer_clear(struct qn_peer *p);

/* WireGuard flood rule: at most QN_INITIATIONS_PER_SECOND accepted M1 per peer.
 * True if an M1 arriving now must be dropped before any ML-KEM operation. */
bool qn_peer_m1_flood(const struct qn_peer *p, uint64_t now_mono_ns);

/* Session lookup by local index (current, previous, pending). NULL if none. */
struct qn_session *qn_peer_find_session(struct qn_peer *p, uint32_t local_idx);
/* Install a new session as current (old current -> previous). */
void qn_peer_rotate_in(struct qn_peer *p, const struct qn_session *s);
/* Drop expired sessions. */
void qn_peer_expire(struct qn_peer *p, uint64_t now_mono_ns);

#endif /* QN_PEER_H */
