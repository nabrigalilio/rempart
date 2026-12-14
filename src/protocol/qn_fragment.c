/* SPDX-License-Identifier: Apache-2.0 */
#include "protocol/qn_fragment.h"
#include "util/qn_util.h"

#include <string.h>

_Static_assert(QN_M1_LEN >= QN_M2_LEN, "reassembly buffer sized for M1");

static size_t frag_data_len(size_t msg_len, unsigned number)
{
	return number == 0 ? (msg_len + 1) / 2 : msg_len / 2;
}

size_t qn_frag_build(uint8_t out[QN_FRAG_MAX_LEN], const uint8_t *msg, size_t msg_len,
                     unsigned number, uint32_t idx, const uint8_t pid[QN_PID_LEN],
                     const uint8_t mac1_key[QN_KEY_LEN], const uint8_t *cookie)
{
	size_t off = number == 0 ? 0 : frag_data_len(msg_len, 0);
	size_t n = frag_data_len(msg_len, number);
	size_t pos = QN_FRAG_HDR_LEN;

	out[QN_FRAG_OFF_TYPE] = (uint8_t)(QN_TYPE_FRAGMENT | (cookie ? QN_TYPE_FLAG_MAC2 : 0));
	qn_put_le32(out + QN_FRAG_OFF_IDX, idx);
	out[QN_FRAG_OFF_FRAG] = (uint8_t)((number << 4) | QN_FRAG_COUNT);
	memcpy(out + QN_FRAG_OFF_PID, pid, QN_PID_LEN);
	memcpy(out + pos, msg + off, n);
	pos += n;

	qn_mac16(out + pos, mac1_key, QN_KEY_LEN, out, pos);
	pos += QN_MAC_LEN;

	if (cookie) {
		qn_mac16(out + pos, cookie, QN_COOKIE_LEN, out, pos);
		pos += QN_MAC_LEN;
	}
	return pos;
}

int qn_frag_parse(struct qn_frag_view *v, const uint8_t *pkt, size_t len)
{
	if (len < QN_FRAG_HDR_LEN + 1 + QN_MAC_LEN || len > QN_FRAG_MAX_LEN)
		return -1;
	if ((pkt[0] & ~QN_TYPE_FLAG_MAC2) != QN_TYPE_FRAGMENT)
		return -1;

	bool has_mac2 = (pkt[0] & QN_TYPE_FLAG_MAC2) != 0;
	size_t macs = QN_MAC_LEN * (has_mac2 ? 2U : 1U);
	if (len < QN_FRAG_HDR_LEN + 1 + macs)
		return -1;

	v->idx = qn_get_le32(pkt + QN_FRAG_OFF_IDX);
	v->number = pkt[QN_FRAG_OFF_FRAG] >> 4;
	v->total = pkt[QN_FRAG_OFF_FRAG] & 0x0f;
	if (v->total != QN_FRAG_COUNT || v->number >= v->total)
		return -1;

	v->pid = pkt + QN_FRAG_OFF_PID;
	v->data = pkt + QN_FRAG_HDR_LEN;
	v->data_len = len - QN_FRAG_HDR_LEN - macs;
	v->mac1 = v->data + v->data_len;
	v->mac2 = has_mac2 ? v->mac1 + QN_MAC_LEN : NULL;
	v->len = len;
	return 0;
}

int qn_frag_mac1_ok(const struct qn_frag_view *v, const uint8_t *pkt,
                    const uint8_t mac1_key[QN_KEY_LEN])
{
	uint8_t m[QN_MAC_LEN];
	qn_mac16(m, mac1_key, QN_KEY_LEN, pkt, (size_t)(v->mac1 - pkt));
	int ok = qn_ct_equal(m, v->mac1, QN_MAC_LEN);
	qn_memzero(m, sizeof(m));
	return ok;
}

int qn_frag_mac2_ok(const struct qn_frag_view *v, const uint8_t *pkt,
                    const uint8_t cookie[QN_COOKIE_LEN])
{
	uint8_t m[QN_MAC_LEN];
	if (!v->mac2)
		return 0;
	qn_mac16(m, cookie, QN_COOKIE_LEN, pkt, (size_t)(v->mac2 - pkt));
	int ok = qn_ct_equal(m, v->mac2, QN_MAC_LEN);
	qn_memzero(m, sizeof(m));
	return ok;
}

void qn_reasm_clear(struct qn_reasm *r)
{
	memset(r, 0, sizeof(*r));
}

int qn_reasm_add(struct qn_reasm *r, const struct qn_frag_view *v, size_t msg_len,
                 uint64_t now)
{
	if (msg_len > sizeof(r->buf) || v->data_len != frag_data_len(msg_len, v->number))
		return -1;

	/* A new handshake from the same peer replaces the slot */
	if (!r->active || r->idx != v->idx || r->msg_len != msg_len) {
		qn_reasm_clear(r);
		r->active = true;
		r->idx = v->idx;
		r->msg_len = msg_len;
		r->started_ns = now;
	}

	size_t off = v->number == 0 ? 0 : frag_data_len(msg_len, 0);
	memcpy(r->buf + off, v->data, v->data_len);
	r->have |= (uint8_t)(1U << v->number);

	return r->have == (1U << QN_FRAG_COUNT) - 1U ? 1 : 0;
}
