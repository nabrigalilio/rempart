/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_session.h — Established transport session (one per handshake).
 */
#ifndef QN_SESSION_H
#define QN_SESSION_H

#include <stdbool.h>
#include <stdint.h>

#include "crypto/qn_crypto.h"
#include "protocol/qn_wire.h"

#define QN_REPLAY_WORDS (QN_REPLAY_WINDOW_BITS / 64U)

/* Sliding anti-replay window (WireGuard / RFC 6479 ring bitmap) */
struct qn_replay {
	uint64_t top;
	uint64_t bitmap[QN_REPLAY_WORDS];
};

struct qn_session {
	bool     active;
	bool     is_initiator;
	bool     confirmed;          /* responder: a valid packet from I was received */
	uint32_t local_idx;          /* index peers put in packets sent to us */
	uint32_t remote_idx;         /* index we put in packets sent to the peer */
	uint8_t  send_key[QN_KEY_LEN];
	uint8_t  send_iv[QN_NONCE_LEN];
	uint8_t  recv_key[QN_KEY_LEN];
	uint8_t  recv_iv[QN_NONCE_LEN];
	uint64_t send_ctr;
	uint64_t decrypt_failures;   /* CFRG AEAD forgery-attempt limit */
	struct qn_replay replay;
	uint64_t created_ns;         /* monotonic */
};

void qn_session_clear(struct qn_session *s);
bool qn_session_expired(const struct qn_session *s, uint64_t now_mono_ns);
bool qn_session_needs_rekey(const struct qn_session *s, uint64_t now_mono_ns);

#endif /* QN_SESSION_H */
