/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_auth.h — Holder of the client PSK: HMAC-SHA384(psk, msg) without exposing psk.
 *
 * Two backends:
 *   - software : psk kept in RAM (responder, tests);
 *   - TPM 2.0  : psk is a non-exportable keyedHash object (initiator), see qn_tpm.h.
 *
 * Rempart2 calls the holder twice:
 *   ck_s = HMAC(psk, ck0)                   once, at start-up (anti-DoS keys)
 *   t    = HMAC(psk, "rp2 m1 auth" || h)    once per M1 (authentication)
 */
#ifndef QN_AUTH_H
#define QN_AUTH_H

#include <stddef.h>
#include <stdint.h>

#include "crypto/qn_crypto.h"

#define QN_AUTH_MAX_MSG 1024U     /* TPM2B_MAX_BUFFER */

enum qn_auth_rc {
	QN_AUTH_OK         =  0,
	QN_AUTH_ERR_NODEV  = -1,  /* /dev/tpmrm0 missing or permission denied */
	QN_AUTH_ERR_ALG    = -2,  /* TPM lacks HMAC-SHA384 */
	QN_AUTH_ERR_LOAD   = -3,  /* blob from another TPM, TPM cleared, blob corrupted */
	QN_AUTH_ERR_POLICY = -4,  /* PCR policy not satisfied */
	QN_AUTH_ERR_LOCK   = -5,  /* dictionary-attack lockout */
	QN_AUTH_ERR_IO     = -6,  /* transient error persisting after retries */
	QN_AUTH_ERR_ARG    = -7,  /* invalid argument (message too long, no backend) */
};

struct qn_auth {
	/* out = HMAC-SHA384(psk, msg); returns enum qn_auth_rc */
	int   (*hmac)(const struct qn_auth *a, uint8_t out[QN_HASH_LEN],
	              const uint8_t *msg, size_t len);
	void   *backend;                 /* TPM backend context, NULL for software */
	uint8_t key[QN_PSK_LEN];         /* software backend only */
};

/* Software backend: copies psk (the caller erases its own copy). */
void qn_auth_soft_init(struct qn_auth *a, const uint8_t psk[QN_PSK_LEN]);
/* Erase the key material held by a (does not close a TPM backend). */
void qn_auth_clear(struct qn_auth *a);
const char *qn_auth_strerror(int rc);

#endif /* QN_AUTH_H */
