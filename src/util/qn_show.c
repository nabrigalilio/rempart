/* SPDX-License-Identifier: Apache-2.0 */
#include "util/qn_show.h"

#include "crypto/qn_crypto.h"
#include "util/qn_util.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static bool g_color;

void qn_show_init(void)
{
	const char *nc = getenv("NO_COLOR");
	g_color = isatty(STDERR_FILENO) && !(nc && nc[0]);
}

const char *qn_c(enum qn_color c)
{
	static const char *const esc[] = {
		[QN_C_RESET] = "\033[0m",
		[QN_C_NEW]   = "\033[1;32m",
		[QN_C_RENEW] = "\033[1;33m",
		[QN_C_KEY]   = "\033[36m",
		[QN_C_PING]  = "\033[34m",
		[QN_C_BAD]   = "\033[1;31m",
		[QN_C_DIM]   = "\033[2m",
	};
	return g_color ? esc[c] : "";
}

void qn_fp(char out[QN_FP_HEX], const uint8_t *in, size_t len)
{
	uint8_t h[QN_HASH_LEN];
	qn_hash(h, in, len);
	qn_hex_encode(out, h, 8);
	qn_memzero(h, sizeof(h));
}

void qn_show_session(const char *who, const char *peer, unsigned num, double prev_age_s,
                     const char ek_fp[QN_FP_HEX], const char ct_fp[QN_FP_HEX],
                     const struct qn_session *s)
{
	/* Direction-based names: both ends print the same fingerprint on the same line */
	const uint8_t *k_ir = s->is_initiator ? s->send_key : s->recv_key;
	const uint8_t *k_ri = s->is_initiator ? s->recv_key : s->send_key;
	char f_ir[QN_FP_HEX], f_ri[QN_FP_HEX];
	qn_fp(f_ir, k_ir, QN_KEY_LEN);
	qn_fp(f_ri, k_ri, QN_KEY_LEN);

	const char *k = qn_c(QN_C_KEY), *d = qn_c(QN_C_DIM), *r = qn_c(QN_C_RESET);
	if (prev_age_s < 0)
		fprintf(stderr, "%s[%s] ══ session #%u created with %s ══%s\n",
		        qn_c(QN_C_NEW), who, num, peer, r);
	else
		fprintf(stderr, "%s[%s] ══ session #%u renewed with %s (previous one lived %.1f s) ══%s\n",
		        qn_c(QN_C_RENEW), who, num, peer, prev_age_s, r);
	fprintf(stderr,
	        "%s    index     local %08x  remote %08x%s\n"
	        "%s    ek_e      %s  %sML-KEM-1024 ephemeral key, 1568 B (I -> R in M1)%s\n"
	        "%s    ct        %s  %sencapsulation, 1568 B (R -> I in M2)%s\n"
	        "%s    k I->R    %s  %sChaCha20-Poly1305 key%s\n"
	        "%s    k R->I    %s  %sChaCha20-Poly1305 key%s\n",
	        k, s->local_idx, s->remote_idx, r,
	        k, ek_fp, d, r,
	        k, ct_fp, d, r,
	        k, f_ir, d, r,
	        k, f_ri, d, r);
	if (s->is_initiator)
		fprintf(stderr, "%s    dk_e erased after decapsulation (forward secrecy)%s\n", d, r);
	fprintf(stderr, "%s    (fingerprints = SHA-384(value)[0..8), identical on both ends)%s\n", d, r);
}
