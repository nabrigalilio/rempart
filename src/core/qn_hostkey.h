/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_hostkey.h — Machine identity (ClientID), computed at start-up, never stored.
 *
 *   ClientID = SHA-384("rp2 tpm id"  || EK of the TPM)[0..16)   if the TPM is usable
 *            = SHA-384("rp2 host id" || /etc/machine-id)[0..16)  otherwise
 *
 * The TPM identity never changes (see qn_tpm.h); /etc/machine-id changes when
 * the OS is reinstalled. The TPM is used for nothing else.
 */
#ifndef QN_HOSTKEY_H
#define QN_HOSTKEY_H

#include <stdint.h>

#include "config/qn_conf.h"

enum qn_id_source { QN_ID_AUTO, QN_ID_TPM, QN_ID_HOST };

/* ClientID from /etc/machine-id. 0 on success, -1 on error (logged). */
int qn_host_client_id(uint8_t id[QN_CLIENT_ID_LEN]);

/* ClientID from src (AUTO: TPM, else /etc/machine-id). *used = source actually
 * used ("TPM endorsement key" or "/etc/machine-id"). 0 on success, -1 on error. */
int qn_client_id(uint8_t id[QN_CLIENT_ID_LEN], enum qn_id_source src, const char **used);

#endif /* QN_HOSTKEY_H */
