/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_crypto.h — Primitive layer (leancrypto backend).
 *
 *   ML-KEM-1024 (FIPS 203), SHA-384 (FIPS 180-4), HMAC-SHA384 (RFC 2104),
 *   HKDF-SHA384 (RFC 5869) with TLS 1.3 HkdfLabel framing,
 *   ChaCha20-Poly1305 (RFC 8439), SP 800-90A DRBG.
 */
#ifndef QN_CRYPTO_H
#define QN_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define QN_HASH_LEN   48U    /* SHA-384 output, ck, h, PRK */
#define QN_KEY_LEN    32U    /* ChaCha20-Poly1305 key */
#define QN_NONCE_LEN  12U    /* ChaCha20-Poly1305 nonce */
#define QN_TAG_LEN    16U    /* Poly1305 tag */
#define QN_MAC_LEN    16U    /* truncated HMAC-SHA384 (MAC1/MAC2/cookie) */
#define QN_HS_MAC_LEN 32U    /* 256-bit HMAC-SHA384 (M1 tag, M2 c_conf) */
#define QN_PSK_LEN    32U

#define QN_EK_LEN     1568U  /* ML-KEM-1024 encapsulation key */
#define QN_DK_LEN     3168U  /* ML-KEM-1024 decapsulation key (expanded) */
#define QN_CT_LEN     1568U  /* ML-KEM-1024 ciphertext */
#define QN_SS_LEN     32U    /* ML-KEM-1024 shared secret */

/* Must be called once before any other function. Returns 0 on success. */
int  qn_crypto_init(void);

void qn_random(uint8_t *buf, size_t len);
void qn_memzero(void *p, size_t len);
/* Constant-time equality: 1 if equal, 0 otherwise */
int  qn_ct_equal(const void *a, const void *b, size_t len);

/* SHA-384 */
void qn_hash(uint8_t out[QN_HASH_LEN], const uint8_t *in, size_t len);
/* MixHash: h <- SHA-384(h || data) */
void qn_mix_hash(uint8_t h[QN_HASH_LEN], const uint8_t *data, size_t len);

/* HMAC-SHA384: full 48 B, 16 B (MAC1/MAC2), and 32 B (handshake auth/conf) */
void qn_hmac(uint8_t out[QN_HASH_LEN], const uint8_t *key, size_t keylen,
             const uint8_t *in, size_t len);
void qn_mac16(uint8_t out[QN_MAC_LEN], const uint8_t *key, size_t keylen,
              const uint8_t *in, size_t len);
void qn_mac32(uint8_t out[QN_HS_MAC_LEN], const uint8_t *key, size_t keylen,
              const uint8_t *in, size_t len);

/* HKDF-Extract(salt, ikm) -> 48 B PRK */
void qn_hkdf_extract(uint8_t prk[QN_HASH_LEN], const uint8_t *salt, size_t saltlen,
                     const uint8_t *ikm, size_t ikmlen);

/* ExpandLabel(secret, label, ctx, L) = HKDF-Expand(secret, info, L)
 * info = be16(L) || u8(4+|label|) || "rp2 " || label || u8(|ctx|) || ctx
 * Returns 0 on success, -1 on invalid arguments. */
int  qn_expand_label(uint8_t *out, size_t outlen,
                     const uint8_t *secret, size_t secretlen,
                     const char *label, const uint8_t *ctx, size_t ctxlen);

/* ChaCha20-Poly1305. seal writes len bytes of ciphertext followed by the 16 B tag. */
void qn_aead_seal(uint8_t *out, const uint8_t key[QN_KEY_LEN],
                  const uint8_t nonce[QN_NONCE_LEN],
                  const uint8_t *pt, size_t len,
                  const uint8_t *ad, size_t adlen);
/* in = ciphertext (inlen - 16 B) || tag. Returns 0 if authentic; pt untouched-safe
 * (zeroed) on failure. */
int  qn_aead_open(uint8_t *pt, const uint8_t key[QN_KEY_LEN],
                  const uint8_t nonce[QN_NONCE_LEN],
                  const uint8_t *in, size_t inlen,
                  const uint8_t *ad, size_t adlen);

/* ML-KEM-1024 */
int  qn_kem_keygen(uint8_t ek[QN_EK_LEN], uint8_t dk[QN_DK_LEN]);
int  qn_kem_encaps(uint8_t ct[QN_CT_LEN], uint8_t ss[QN_SS_LEN], const uint8_t ek[QN_EK_LEN]);
/* Implicit rejection: an invalid ct yields a pseudorandom ss, never an error. */
int  qn_kem_decaps(uint8_t ss[QN_SS_LEN], const uint8_t ct[QN_CT_LEN], const uint8_t dk[QN_DK_LEN]);
/* FIPS 203 §7.2 encapsulation key check (type: fixed length; modulus:
 * every 12-bit coefficient of the t vector < q = 3329). 0 if valid. */
int  qn_kem_check_ek(const uint8_t ek[QN_EK_LEN]);

#endif /* QN_CRYPTO_H */
