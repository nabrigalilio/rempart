/* SPDX-License-Identifier: Apache-2.0 */
#include "core/qn_peer.h"
#include "protocol/qn_wire.h"
#include "util/qn_util.h"

#include <string.h>

int qn_peer_keys_derive(struct qn_peer_keys *k, const uint8_t psk[QN_PSK_LEN])
{
	struct qn_auth a;
	qn_auth_soft_init(&a, psk);
	int rc = qn_peer_keys_derive_auth(k, &a);
	qn_auth_clear(&a);
	return rc;
}

int qn_peer_keys_derive_auth(struct qn_peer_keys *k, const struct qn_auth *a)
{
	static const char name[] = QN_PROTOCOL_NAME;
	static const char prologue[] = QN_PROLOGUE;
	uint8_t ck0[QN_HASH_LEN];
	uint8_t buf[QN_HASH_LEN + sizeof(prologue) - 1];
	int rc = 0;

	memset(k, 0, sizeof(*k));

	qn_hash(ck0, (const uint8_t *)name, sizeof(name) - 1);
	memcpy(buf, ck0, QN_HASH_LEN);
	memcpy(buf + QN_HASH_LEN, prologue, sizeof(prologue) - 1);
	qn_hash(k->h_p, buf, sizeof(buf));                       /* h0 */

	k->auth = *a;
	rc = a->hmac(a, k->ck_s, ck0, QN_HASH_LEN);              /* ck_s = HMAC(psk, ck0) */
	if (rc != QN_AUTH_OK)
		goto out;

	rc |= qn_expand_label(k->pid, QN_PID_LEN, k->ck_s, QN_HASH_LEN, "pid", NULL, 0);
	rc |= qn_expand_label(k->mac1_i, QN_KEY_LEN, k->ck_s, QN_HASH_LEN, "mac1 i", NULL, 0);
	rc |= qn_expand_label(k->mac1_r, QN_KEY_LEN, k->ck_s, QN_HASH_LEN, "mac1 r", NULL, 0);
	rc |= qn_expand_label(k->cookie_key, QN_KEY_LEN, k->ck_s, QN_HASH_LEN, "cookie", NULL, 0);

	qn_mix_hash(k->h_p, k->pid, QN_PID_LEN);                 /* h_p = H(h0 || pid) */
	if (rc)
		rc = QN_AUTH_ERR_ARG;
out:
	qn_memzero(ck0, sizeof(ck0));
	qn_memzero(buf, sizeof(buf));
	if (rc)
		qn_memzero(k, sizeof(*k));
	return rc;
}

void qn_peer_init(struct qn_peer *p, const struct qn_peer_keys *k)
{
	memset(p, 0, sizeof(*p));
	p->keys = *k;
}

void qn_peer_clear(struct qn_peer *p)
{
	qn_memzero(p, sizeof(*p));
}

bool qn_peer_m1_flood(const struct qn_peer *p, uint64_t now)
{
	return p->last_m1_ns != 0 &&
	       now - p->last_m1_ns < QN_NS_PER_SEC / QN_INITIATIONS_PER_SECOND;
}

struct qn_session *qn_peer_find_session(struct qn_peer *p, uint32_t idx)
{
	struct qn_session *c[] = { &p->current, &p->previous, &p->pending };
	for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++)
		if (c[i]->active && c[i]->local_idx == idx)
			return c[i];
	return NULL;
}

void qn_peer_rotate_in(struct qn_peer *p, const struct qn_session *s)
{
	qn_session_clear(&p->previous);
	p->previous = p->current;
	p->current = *s;
}

void qn_peer_expire(struct qn_peer *p, uint64_t now)
{
	struct qn_session *c[] = { &p->current, &p->previous, &p->pending };
	for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++)
		if (c[i]->active && qn_session_expired(c[i], now))
			qn_session_clear(c[i]);
	if (p->hs.pending &&
	    now - p->hs.sent_ns >= QN_REKEY_TIMEOUT_S * QN_NS_PER_SEC)
		qn_hs_initiator_clear(&p->hs);
	if (p->reasm.active &&
	    now - p->reasm.started_ns >= QN_REKEY_TIMEOUT_S * QN_NS_PER_SEC)
		qn_reasm_clear(&p->reasm);
	if (p->cookie_birth_ns &&
	    now - p->cookie_birth_ns >= QN_COOKIE_SECRET_LIFE_S * QN_NS_PER_SEC) {
		qn_memzero(p->cookie, sizeof(p->cookie));
		p->cookie_birth_ns = 0;
	}
}
