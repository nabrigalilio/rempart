/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_config.h — PSK file handling.
 *
 * File format: 64 hexadecimal characters (32 bytes) followed by an optional
 * newline. The file must be a regular file not readable by group/others.
 */
#ifndef QN_CONFIG_H
#define QN_CONFIG_H

#include <stdint.h>

#include "crypto/qn_crypto.h"

#define QN_DEFAULT_PSK_FILE "psk.key"
#define QN_MAX_PEERS        16U

/* 0 on success. Refuses files with mode & 077 != 0. */
int qn_psk_load(const char *path, uint8_t psk[QN_PSK_LEN]);
/* Create a new PSK file (O_EXCL, mode 0600). 0 on success. */
int qn_psk_generate(const char *path);

#endif /* QN_CONFIG_H */
