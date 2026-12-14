/* SPDX-License-Identifier: Apache-2.0 */
#include "core/qn_auth.h"

#include <string.h>

static int soft_hmac(const struct qn_auth *a, uint8_t out[QN_HASH_LEN],
                     const uint8_t *msg, size_t len)
{
	if (len > QN_AUTH_MAX_MSG)
		return QN_AUTH_ERR_ARG;
	qn_hmac(out, a->key, QN_PSK_LEN, msg, len);
	return QN_AUTH_OK;
}

void qn_auth_soft_init(struct qn_auth *a, const uint8_t psk[QN_PSK_LEN])
{
	memset(a, 0, sizeof(*a));
	memcpy(a->key, psk, QN_PSK_LEN);
	a->hmac = soft_hmac;
}

void qn_auth_clear(struct qn_auth *a)
{
	qn_memzero(a, sizeof(*a));
}

const char *qn_auth_strerror(int rc)
{
	switch (rc) {
	case QN_AUTH_OK:         return "ok";
	case QN_AUTH_ERR_NODEV:  return "TPM not accessible (/dev/tpmrm0, group tss)";
	case QN_AUTH_ERR_ALG:    return "TPM lacks HMAC-SHA384";
	case QN_AUTH_ERR_LOAD:   return "TPM key blob not loadable (other TPM, TPM cleared, corrupted)";
	case QN_AUTH_ERR_POLICY: return "TPM PCR policy not satisfied";
	case QN_AUTH_ERR_LOCK:   return "TPM dictionary-attack lockout";
	case QN_AUTH_ERR_IO:     return "TPM I/O error";
	case QN_AUTH_ERR_ARG:    return "invalid argument";
	default:                 return "unknown";
	}
}
