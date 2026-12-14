/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_fragment.h — Handshake fragments (M1/M2 are always sent as 2 fragments).
 *
 *   off 0  type   1   0x05, | 0x80 when MAC2 present
 *   off 1  idx    4   idx_I (both directions)
 *   off 5  frag   1   (number << 4) | total
 *   off 6  pid    8
 *   off 14 data   n   fragment 0: ceil(L/2), fragment 1: floor(L/2)
 *          MAC1  16   HMAC-SHA384(K_mac1_dir, [0, 14+n))[0..16)
 *          MAC2  16   HMAC-SHA384(cookie,     [0, 30+n))[0..16)   (optional)
 */
#ifndef QN_FRAGMENT_H
#define QN_FRAGMENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protocol/qn_wire.h"

struct qn_frag_view {
	uint32_t       idx;
	unsigned       number;
	unsigned       total;
	const uint8_t *pid;
	const uint8_t *data;
	size_t         data_len;
	const uint8_t *mac1;
	const uint8_t *mac2;         /* NULL if absent */
	size_t         len;          /* whole datagram */
};

/* Build fragment `number` (0 or 1) of a logical message. Returns datagram length. */
size_t qn_frag_build(uint8_t out[QN_FRAG_MAX_LEN], const uint8_t *msg, size_t msg_len,
                     unsigned number, uint32_t idx, const uint8_t pid[QN_PID_LEN],
                     const uint8_t mac1_key[QN_KEY_LEN],
                     const uint8_t *cookie /* QN_COOKIE_LEN or NULL */);

/* Parse the header. 0 on success. Does not authenticate. */
int  qn_frag_parse(struct qn_frag_view *v, const uint8_t *pkt, size_t len);
/* Constant-time MAC checks: 1 if valid */
int  qn_frag_mac1_ok(const struct qn_frag_view *v, const uint8_t *pkt,
                     const uint8_t mac1_key[QN_KEY_LEN]);
int  qn_frag_mac2_ok(const struct qn_frag_view *v, const uint8_t *pkt,
                     const uint8_t cookie[QN_COOKIE_LEN]);

/* Reassembly of one logical message (one slot per peer and direction) */
struct qn_reasm {
	bool     active;
	uint32_t idx;
	uint8_t  have;               /* bit i = fragment i received */
	size_t   msg_len;
	uint64_t started_ns;
	uint8_t  buf[QN_M1_LEN];     /* M1_LEN >= M2_LEN */
};

void qn_reasm_clear(struct qn_reasm *r);
/* Add an authenticated fragment. Returns 1 when the message is complete,
 * 0 if more fragments are needed, -1 if the fragment is inconsistent. */
int  qn_reasm_add(struct qn_reasm *r, const struct qn_frag_view *v, size_t msg_len,
                  uint64_t now_mono_ns);

#endif /* QN_FRAGMENT_H */
