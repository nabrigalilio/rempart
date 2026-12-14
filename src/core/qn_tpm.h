/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_tpm.h — Fixed machine identity from the TPM 2.0 (tpm2-tss ESYS, /dev/tpmrm0).
 *
 * The TPM is used for one thing only: a ClientID that never changes.
 *
 *   ClientID (tpm) = SHA-384("rp2 tpm id" || x || y of the EK)[0..16)
 *
 * EK = Endorsement Key, re-created from the TCG EK Credential Profile template
 * L-2 (ECC NIST P-256): the same public key as the manufacturer's EK
 * certificate. It derives from the endorsement primary seed, set at
 * manufacturing: unchanged by an OS reinstall (unlike /etc/machine-id) and by
 * TPM2_Clear (which only renews the owner seed). Nothing is written to the TPM;
 * the EK is flushed right after reading its public part.
 *
 * Endorsement authorization assumed empty (Linux default).
 * Access: /dev/tpmrm0 is root:tss 0660 (root, or a member of group tss).
 */
#ifndef QN_TPM_H
#define QN_TPM_H

#include <stdint.h>

#include "config/qn_conf.h"

/* 0 on success, -1 if no usable TPM (reason logged unless quiet). */
int qn_tpm_client_id(uint8_t id[QN_CLIENT_ID_LEN], int quiet);

#endif /* QN_TPM_H */
