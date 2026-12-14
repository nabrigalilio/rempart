/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_cookie.h — DoS cookie (MAC2) and Cookie Reply.
 *
 *   cookie = HMAC-SHA384(R_secret, src_addr || src_port)[0..16), R_secret rotated every 120 s
 *   Cookie Reply (53 B): type(1) idx_I(4) nonce(16) ChaCha20-Poly1305(k_box, 0, cookie, AD = MAC1)
 *   k_box  = ExpandLabel(K_cookie, "cookie box", nonce, 32)
 *
 * A fresh key per reply (nonce-derived) replaces XChaCha20, which leancrypto
 * does not provide: with a fixed K_cookie and random 96-bit nonces, collisions
 * would become likely after ~2^32 replies.
 */
#ifndef QN_COOKIE_H
#define QN_COOKIE_H

#include <stddef.h>
#include <stdint.h>

#include "protocol/qn_wire.h"

struct qn_cookie_checker {
	uint8_t  secret[32];
	uint64_t birth_ns;    /* monotonic; 0 = not initialised */
};

/* addr = raw source address bytes (e.g. IPv4 || port, network order) */
void   qn_cookie_compute(struct qn_cookie_checker *c, const uint8_t *addr, size_t addr_len,
                         uint64_t now_mono_ns, uint8_t out[QN_COOKIE_LEN]);

size_t qn_cookie_reply_build(uint8_t out[QN_CR_LEN], uint32_t idx_i,
                             const uint8_t cookie[QN_COOKIE_LEN],
                             const uint8_t cookie_key[QN_KEY_LEN],
                             const uint8_t mac1[QN_MAC_LEN]);

/* Returns 0 and the cookie if authentic. *idx_out = idx_I of the reply. */
int    qn_cookie_reply_open(uint8_t cookie[QN_COOKIE_LEN], uint32_t *idx_out,
                            const uint8_t *pkt, size_t len,
                            const uint8_t cookie_key[QN_KEY_LEN],
                            const uint8_t mac1[QN_MAC_LEN]);

#endif /* QN_COOKIE_H */
