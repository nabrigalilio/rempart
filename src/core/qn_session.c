/* SPDX-License-Identifier: Apache-2.0 */
#include "core/qn_session.h"
#include "util/qn_util.h"

void qn_session_clear(struct qn_session *s)
{
	qn_memzero(s, sizeof(*s));
}

bool qn_session_expired(const struct qn_session *s, uint64_t now)
{
	if (!s->active)
		return true;
	return now - s->created_ns >= QN_REJECT_AFTER_TIME_S * QN_NS_PER_SEC ||
	       s->send_ctr >= QN_REJECT_AFTER_MESSAGES ||
	       s->decrypt_failures >= QN_MAX_DECRYPT_FAILURES;
}

bool qn_session_needs_rekey(const struct qn_session *s, uint64_t now)
{
	if (!s->active)
		return true;
	return now - s->created_ns >= QN_REKEY_AFTER_TIME_S * QN_NS_PER_SEC ||
	       s->send_ctr >= QN_REKEY_AFTER_MESSAGES;
}
