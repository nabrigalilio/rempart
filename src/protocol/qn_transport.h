/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_transport.h — Transport data packets.
 *
 *   type(1)=0x04 | idx_receiver(4) | ctr(8, le64) | ChaCha20-Poly1305(payload) | tag(16)
 *   nonce = iv XOR (0^4 || be64(ctr)),  AD = 13-byte header.
 * A zero-length payload is a keepalive.
 */
#ifndef QN_TRANSPORT_H
#define QN_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#include "core/qn_session.h"

/* Returns datagram length, 0 if the session may no longer send. */
size_t qn_transport_seal(struct qn_session *s, const uint8_t *payload, size_t len,
                         uint8_t *out, size_t out_cap);

/* Peek the receiver index of a data packet. -1 if not a data packet. */
int    qn_transport_peek_idx(const uint8_t *pkt, size_t len, uint32_t *idx);

/* Authenticate, decrypt and replay-check. Returns payload length, -1 on failure. */
long   qn_transport_open(struct qn_session *s, const uint8_t *pkt, size_t len,
                         uint8_t *payload, size_t payload_cap);

#endif /* QN_TRANSPORT_H */
