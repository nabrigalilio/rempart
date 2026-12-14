/* SPDX-License-Identifier: Apache-2.0 */
#include "protocol/qn_transport.h"
#include "util/qn_util.h"

#include <string.h>

#define WORD_BITS 64U
#define WINDOW    (QN_REPLAY_WINDOW_BITS - WORD_BITS)

static void make_nonce(uint8_t n[QN_NONCE_LEN], const uint8_t iv[QN_NONCE_LEN], uint64_t ctr)
{
	uint8_t c[QN_NONCE_LEN] = { 0 };
	qn_put_be64(c + 4, ctr);
	for (unsigned i = 0; i < QN_NONCE_LEN; i++)
		n[i] = iv[i] ^ c[i];
}

/* WireGuard counter_validate(): ring of QN_REPLAY_WORDS 64-bit words.
 * Must only be called after the packet has been authenticated. */
static int replay_check_and_set(struct qn_replay *r, uint64_t ctr)
{
	uint64_t index = ctr / WORD_BITS;

	if (ctr >= QN_REJECT_AFTER_MESSAGES)
		return -1;

	if (ctr > r->top) {
		uint64_t index_current = r->top / WORD_BITS;
		uint64_t diff = index - index_current;
		if (diff > QN_REPLAY_WORDS)
			diff = QN_REPLAY_WORDS;
		for (uint64_t i = 1; i <= diff; i++)
			r->bitmap[(index_current + i) % QN_REPLAY_WORDS] = 0;
		r->top = ctr;
	} else if (r->top - ctr >= WINDOW) {
		return -1;
	}

	uint64_t *w = &r->bitmap[index % QN_REPLAY_WORDS];
	uint64_t bit = 1ULL << (ctr % WORD_BITS);
	if (*w & bit)
		return -1;
	*w |= bit;
	return 0;
}

size_t qn_transport_seal(struct qn_session *s, const uint8_t *payload, size_t len,
                         uint8_t *out, size_t out_cap)
{
	uint8_t nonce[QN_NONCE_LEN];

	if (!s->active || s->send_ctr >= QN_REJECT_AFTER_MESSAGES ||
	    len > QN_MAX_PAYLOAD || out_cap < QN_DATA_HDR_LEN + len + QN_TAG_LEN)
		return 0;
	/* Responder never speaks first on a session (WireGuard rule) */
	if (!s->is_initiator && !s->confirmed)
		return 0;

	uint64_t ctr = s->send_ctr++;
	out[QN_DATA_OFF_TYPE] = QN_TYPE_DATA;
	qn_put_le32(out + QN_DATA_OFF_IDX, s->remote_idx);
	qn_put_le64(out + QN_DATA_OFF_CTR, ctr);
	make_nonce(nonce, s->send_iv, ctr);
	qn_aead_seal(out + QN_DATA_HDR_LEN, s->send_key, nonce, payload, len,
	             out, QN_DATA_HDR_LEN);
	return QN_DATA_HDR_LEN + len + QN_TAG_LEN;
}

int qn_transport_peek_idx(const uint8_t *pkt, size_t len, uint32_t *idx)
{
	if (len < QN_DATA_MIN_LEN || pkt[QN_DATA_OFF_TYPE] != QN_TYPE_DATA)
		return -1;
	*idx = qn_get_le32(pkt + QN_DATA_OFF_IDX);
	return 0;
}

long qn_transport_open(struct qn_session *s, const uint8_t *pkt, size_t len,
                       uint8_t *payload, size_t payload_cap)
{
	uint8_t nonce[QN_NONCE_LEN];

	if (!s->active || s->decrypt_failures >= QN_MAX_DECRYPT_FAILURES ||
	    len < QN_DATA_MIN_LEN || pkt[QN_DATA_OFF_TYPE] != QN_TYPE_DATA)
		return -1;
	size_t plen = len - QN_DATA_HDR_LEN - QN_TAG_LEN;
	if (plen > payload_cap)
		return -1;

	uint64_t ctr = qn_get_le64(pkt + QN_DATA_OFF_CTR);
	if (ctr >= QN_REJECT_AFTER_MESSAGES)
		return -1;
	make_nonce(nonce, s->recv_iv, ctr);
	if (qn_aead_open(payload, s->recv_key, nonce, pkt + QN_DATA_HDR_LEN,
	                 len - QN_DATA_HDR_LEN, pkt, QN_DATA_HDR_LEN) != 0) {
		if (++s->decrypt_failures >= QN_MAX_DECRYPT_FAILURES)
			s->active = false;
		return -1;
	}
	if (replay_check_and_set(&s->replay, ctr) != 0) {
		qn_memzero(payload, plen);
		return -1;
	}
	s->confirmed = true;
	return (long)plen;
}
