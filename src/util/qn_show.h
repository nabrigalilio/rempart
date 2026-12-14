/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_show.h — Human-readable session display for the demo programs.
 *
 * Colours (stderr only, disabled when stderr is not a terminal or NO_COLOR is set):
 *   green   new session          cyan   ephemeral values and keys
 *   yellow  session renewal      blue   ping / pong
 *   red     loss, failure
 *
 * Secrets are never printed: every value is shown as a fingerprint,
 * fp(x) = SHA-384(x)[0..8) in hex. Both ends print the same fingerprints for
 * the same session, so they can be compared side by side.
 */
#ifndef QN_SHOW_H
#define QN_SHOW_H

#include <stddef.h>
#include <stdint.h>

#include "core/qn_session.h"

#define QN_FP_HEX 17U   /* 8 bytes in hex + NUL */

enum qn_color { QN_C_RESET, QN_C_NEW, QN_C_RENEW, QN_C_KEY, QN_C_PING, QN_C_BAD, QN_C_DIM };

void        qn_show_init(void);
const char *qn_c(enum qn_color c);       /* escape sequence, "" without colours */
void        qn_fp(char out[QN_FP_HEX], const uint8_t *in, size_t len);

/* Session block. prev_age_s < 0: first session; otherwise age of the session replaced. */
void qn_show_session(const char *who, const char *peer, unsigned num, double prev_age_s,
                     const char ek_fp[QN_FP_HEX], const char ct_fp[QN_FP_HEX],
                     const struct qn_session *s);

#endif /* QN_SHOW_H */
