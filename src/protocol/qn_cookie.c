/* SPDX-License-Identifier: Apache-2.0 */
#include "protocol/qn_cookie.h"
#include "util/qn_util.h"

#include <string.h>

static const uint8_t zero_nonce[QN_NONCE_LEN];

void qn_cookie_compute(struct qn_cookie_checker *c, const uint8_t *addr, size_t addr_len,
                       uint64_t now, uint8_t out[QN_COOKIE_LEN])
{
	if (c->birth_ns == 0 || now - c->birth_ns >= QN_COOKIE_SECRET_LIFE_S * QN_NS_PER_SEC) {
		qn_random(c->secret, sizeof(c->secret));
		c->birth_ns = now ? now : 1;
	}
	qn_mac16(out, c->secret, sizeof(c->secret), addr, addr_len);
}

static int box_key(uint8_t k[QN_KEY_LEN], const uint8_t cookie_key[QN_KEY_LEN],
                   const uint8_t nonce[QN_CR_NONCE_LEN])
{
	return qn_expand_label(k, QN_KEY_LEN, cookie_key, QN_KEY_LEN,
	                       "cookie box", nonce, QN_CR_NONCE_LEN);
}

size_t qn_cookie_reply_build(uint8_t out[QN_CR_LEN], uint32_t idx_i,
                             const uint8_t cookie[QN_COOKIE_LEN],
                             const uint8_t cookie_key[QN_KEY_LEN],
                             const uint8_t mac1[QN_MAC_LEN])
{
	uint8_t k[QN_KEY_LEN];

	out[QN_CR_OFF_TYPE] = QN_TYPE_COOKIE;
	qn_put_le32(out + QN_CR_OFF_IDX, idx_i);
	qn_random(out + QN_CR_OFF_NONCE, QN_CR_NONCE_LEN);
	if (box_key(k, cookie_key, out + QN_CR_OFF_NONCE) != 0)
		return 0;
	qn_aead_seal(out + QN_CR_OFF_BOX, k, zero_nonce, cookie, QN_COOKIE_LEN, mac1, QN_MAC_LEN);
	qn_memzero(k, sizeof(k));
	return QN_CR_LEN;
}

int qn_cookie_reply_open(uint8_t cookie[QN_COOKIE_LEN], uint32_t *idx_out,
                         const uint8_t *pkt, size_t len,
                         const uint8_t cookie_key[QN_KEY_LEN],
                         const uint8_t mac1[QN_MAC_LEN])
{
	uint8_t k[QN_KEY_LEN];
	int rc;

	if (len != QN_CR_LEN || pkt[QN_CR_OFF_TYPE] != QN_TYPE_COOKIE)
		return -1;
	if (box_key(k, cookie_key, pkt + QN_CR_OFF_NONCE) != 0)
		return -1;
	rc = qn_aead_open(cookie, k, zero_nonce, pkt + QN_CR_OFF_BOX,
	                  QN_COOKIE_LEN + QN_TAG_LEN, mac1, QN_MAC_LEN);
	qn_memzero(k, sizeof(k));
	if (rc == 0)
		*idx_out = qn_get_le32(pkt + QN_CR_OFF_IDX);
	return rc;
}
