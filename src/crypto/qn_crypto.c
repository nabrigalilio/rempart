/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_crypto.c — leancrypto-backed primitives for Rempart2.
 */
#include "crypto/qn_crypto.h"

#include <leancrypto.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(struct lc_kyber_1024_pk) == QN_EK_LEN, "ML-KEM-1024 ek size");
_Static_assert(sizeof(struct lc_kyber_1024_sk) == QN_DK_LEN, "ML-KEM-1024 dk size");
_Static_assert(sizeof(struct lc_kyber_1024_ct) == QN_CT_LEN, "ML-KEM-1024 ct size");
_Static_assert(sizeof(struct lc_kyber_1024_ss) == QN_SS_LEN, "ML-KEM-1024 ss size");

int qn_crypto_init(void)
{
	return lc_init(LC_INIT_NON_PQC_ENABLED) < 0 ? -1 : 0;
}

void qn_random(uint8_t *buf, size_t len)
{
	/* A DRBG failure is unrecoverable: never continue with predictable bytes */
	if (lc_rng_generate(lc_seeded_rng, NULL, 0, buf, len) < 0)
		abort();
}

void qn_memzero(void *p, size_t len)
{
	if (p && len)
		lc_memset_secure(p, 0, len);
}

int qn_ct_equal(const void *a, const void *b, size_t len)
{
	return lc_memcmp_secure(a, len, b, len) == 0;
}

void qn_hash(uint8_t out[QN_HASH_LEN], const uint8_t *in, size_t len)
{
	LC_SHA384_CTX_ON_STACK(ctx);
	lc_hash_init(ctx);
	if (len)
		lc_hash_update(ctx, in, len);
	lc_hash_final(ctx, out);
	lc_hash_zero(ctx);
}

void qn_mix_hash(uint8_t h[QN_HASH_LEN], const uint8_t *data, size_t len)
{
	LC_SHA384_CTX_ON_STACK(ctx);
	lc_hash_init(ctx);
	lc_hash_update(ctx, h, QN_HASH_LEN);
	if (len)
		lc_hash_update(ctx, data, len);
	lc_hash_final(ctx, h);
	lc_hash_zero(ctx);
}

void qn_hmac(uint8_t out[QN_HASH_LEN], const uint8_t *key, size_t keylen,
             const uint8_t *in, size_t len)
{
	static const uint8_t empty = 0;
	lc_hmac(lc_sha384, key, keylen, len ? in : &empty, len, out);
}

void qn_mac16(uint8_t out[QN_MAC_LEN], const uint8_t *key, size_t keylen,
              const uint8_t *in, size_t len)
{
	uint8_t full[QN_HASH_LEN];
	qn_hmac(full, key, keylen, in, len);
	memcpy(out, full, QN_MAC_LEN);
	qn_memzero(full, sizeof(full));
}

void qn_mac32(uint8_t out[QN_HS_MAC_LEN], const uint8_t *key, size_t keylen,
              const uint8_t *in, size_t len)
{
	uint8_t full[QN_HASH_LEN];
	qn_hmac(full, key, keylen, in, len);
	memcpy(out, full, QN_HS_MAC_LEN);
	qn_memzero(full, sizeof(full));
}

void qn_hkdf_extract(uint8_t prk[QN_HASH_LEN], const uint8_t *salt, size_t saltlen,
                     const uint8_t *ikm, size_t ikmlen)
{
	/* RFC 5869 §2.2: PRK = HMAC-Hash(salt, IKM) */
	qn_hmac(prk, salt, saltlen, ikm, ikmlen);
}

#define QN_LABEL_PREFIX     "rp2 "
#define QN_LABEL_MAX        32U
#define QN_LABEL_CTX_MAX    64U

int qn_expand_label(uint8_t *out, size_t outlen,
                    const uint8_t *secret, size_t secretlen,
                    const char *label, const uint8_t *ctx, size_t ctxlen)
{
	/* T(i) = HMAC(secret, T(i-1) || info || i), RFC 5869 §2.3 */
	uint8_t buf[QN_HASH_LEN + 2 + 1 + 4 + QN_LABEL_MAX + 1 + QN_LABEL_CTX_MAX + 1];
	uint8_t t[QN_HASH_LEN];
	size_t label_len = strlen(label);

	if (outlen == 0 || outlen > 255 * QN_HASH_LEN || outlen > 0xffff ||
	    label_len > QN_LABEL_MAX || ctxlen > QN_LABEL_CTX_MAX ||
	    (ctxlen && !ctx))
		return -1;

	/* info */
	uint8_t info[2 + 1 + 4 + QN_LABEL_MAX + 1 + QN_LABEL_CTX_MAX];
	size_t ilen = 0;
	info[ilen++] = (uint8_t)(outlen >> 8);
	info[ilen++] = (uint8_t)outlen;
	info[ilen++] = (uint8_t)(4 + label_len);
	memcpy(info + ilen, QN_LABEL_PREFIX, 4);           ilen += 4;
	memcpy(info + ilen, label, label_len);             ilen += label_len;
	info[ilen++] = (uint8_t)ctxlen;
	if (ctxlen) {
		memcpy(info + ilen, ctx, ctxlen);
		ilen += ctxlen;
	}

	size_t done = 0, tlen = 0;
	for (uint8_t i = 1; done < outlen; i++) {
		size_t blen = 0;
		memcpy(buf, t, tlen);           blen += tlen;
		memcpy(buf + blen, info, ilen); blen += ilen;
		buf[blen++] = i;
		qn_hmac(t, secret, secretlen, buf, blen);
		tlen = QN_HASH_LEN;
		size_t n = (outlen - done < QN_HASH_LEN) ? outlen - done : QN_HASH_LEN;
		memcpy(out + done, t, n);
		done += n;
	}

	qn_memzero(t, sizeof(t));
	qn_memzero(buf, sizeof(buf));
	return 0;
}

void qn_aead_seal(uint8_t *out, const uint8_t key[QN_KEY_LEN],
                  const uint8_t nonce[QN_NONCE_LEN],
                  const uint8_t *pt, size_t len,
                  const uint8_t *ad, size_t adlen)
{
	static const uint8_t empty = 0;
	LC_CHACHA20_POLY1305_CTX_ON_STACK(ctx);

	if (lc_aead_setkey(ctx, key, QN_KEY_LEN, nonce, QN_NONCE_LEN) < 0 ||
	    lc_aead_encrypt(ctx, len ? pt : &empty, out, len,
	                    adlen ? ad : &empty, adlen, out + len, QN_TAG_LEN) < 0)
		abort(); /* only possible on programming error */
	lc_aead_zero(ctx);
}

int qn_aead_open(uint8_t *pt, const uint8_t key[QN_KEY_LEN],
                 const uint8_t nonce[QN_NONCE_LEN],
                 const uint8_t *in, size_t inlen,
                 const uint8_t *ad, size_t adlen)
{
	static const uint8_t empty = 0;
	uint8_t sink;
	int rc = -1;

	if (inlen < QN_TAG_LEN)
		return -1;
	size_t len = inlen - QN_TAG_LEN;

	LC_CHACHA20_POLY1305_CTX_ON_STACK(ctx);
	if (lc_aead_setkey(ctx, key, QN_KEY_LEN, nonce, QN_NONCE_LEN) == 0)
		rc = lc_aead_decrypt(ctx, len ? in : &empty, len ? pt : &sink, len,
		                     adlen ? ad : &empty, adlen, in + len, QN_TAG_LEN);
	lc_aead_zero(ctx);

	if (rc < 0) {
		qn_memzero(pt, len);
		return -1;
	}
	return 0;
}

int qn_kem_keygen(uint8_t ek[QN_EK_LEN], uint8_t dk[QN_DK_LEN])
{
	struct lc_kyber_1024_pk pk;
	struct lc_kyber_1024_sk sk;
	int rc = lc_kyber_1024_keypair(&pk, &sk, lc_seeded_rng);
	if (rc == 0) {
		memcpy(ek, pk.pk, QN_EK_LEN);
		memcpy(dk, sk.sk, QN_DK_LEN);
	}
	qn_memzero(&sk, sizeof(sk));
	return rc < 0 ? -1 : 0;
}

int qn_kem_encaps(uint8_t ct[QN_CT_LEN], uint8_t ss[QN_SS_LEN], const uint8_t ek[QN_EK_LEN])
{
	struct lc_kyber_1024_pk pk;
	struct lc_kyber_1024_ct c;
	struct lc_kyber_1024_ss s;

	memcpy(pk.pk, ek, QN_EK_LEN);
	int rc = lc_kyber_1024_enc(&c, &s, &pk);
	if (rc == 0) {
		memcpy(ct, c.ct, QN_CT_LEN);
		memcpy(ss, s.ss, QN_SS_LEN);
	}
	qn_memzero(&s, sizeof(s));
	return rc < 0 ? -1 : 0;
}

int qn_kem_decaps(uint8_t ss[QN_SS_LEN], const uint8_t ct[QN_CT_LEN], const uint8_t dk[QN_DK_LEN])
{
	struct lc_kyber_1024_sk sk;
	struct lc_kyber_1024_ct c;
	struct lc_kyber_1024_ss s;

	memcpy(sk.sk, dk, QN_DK_LEN);
	memcpy(c.ct, ct, QN_CT_LEN);
	int rc = lc_kyber_1024_dec(&s, &c, &sk);
	if (rc == 0)
		memcpy(ss, s.ss, QN_SS_LEN);
	qn_memzero(&sk, sizeof(sk));
	qn_memzero(&s, sizeof(s));
	return rc < 0 ? -1 : 0;
}

int qn_kem_check_ek(const uint8_t ek[QN_EK_LEN])
{
	/* ek = ByteEncode12(t_hat) (k = 4 polynomials x 256 coefficients = 1536 B) || rho (32 B).
	 * Modulus check: ByteEncode12(ByteDecode12(t)) == t  <=>  every coefficient < q.
	 * ek is public: no constant-time requirement. */
	enum { Q = 3329, T_BYTES = 1536 };
	for (size_t i = 0; i < T_BYTES; i += 3) {
		uint16_t c0 = (uint16_t)(ek[i] | ((ek[i + 1] & 0x0f) << 8));
		uint16_t c1 = (uint16_t)((ek[i + 1] >> 4) | (ek[i + 2] << 4));
		if (c0 >= Q || c1 >= Q)
			return -1;
	}
	return 0;
}
