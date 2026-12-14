/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_wire.h — Rempart2 wire formats (Rempart2_NNpsk0_MLKEM1024_ChaChaPoly_SHA384).
 *
 * All multi-byte integers are little-endian unless stated otherwise.
 * Formats are serialised field by field (no packed structs): offsets below are
 * the normative layout, see docs/REMPART2_HANDSHAKE.md.
 */
#ifndef QN_WIRE_H
#define QN_WIRE_H

#include "crypto/qn_crypto.h"

#define QN_PROTOCOL_NAME "Rempart2_NNpsk0_MLKEM1024_ChaChaPoly_SHA384"
#define QN_PROLOGUE      "Rempart v2"
#define QN_M1_AUTH_LABEL "rp2 m1 auth"   /* t = HMAC(psk, label || h2 || le64(ts)) */

/* ── Message types (first byte of every datagram) ─────────────────── */
#define QN_TYPE_M1          0x01  /* logical, carried in fragments only */
#define QN_TYPE_M2          0x02  /* logical, carried in fragments only */
#define QN_TYPE_COOKIE      0x03
#define QN_TYPE_DATA        0x04
#define QN_TYPE_FRAGMENT    0x05
#define QN_TYPE_FLAG_MAC2   0x80  /* fragment carries a MAC2 (cookie) */

/* ── Field sizes ──────────────────────────────────────────────────── */
#define QN_IDX_LEN   4U
#define QN_PID_LEN   8U
#define QN_TS_LEN    8U
#define QN_COOKIE_LEN 16U

/* ── M1 (logical, 1,621 B) ────────────────────────────────────────── */
#define QN_M1_OFF_TYPE  0U
#define QN_M1_OFF_IDX   1U
#define QN_M1_OFF_PID   5U
#define QN_M1_OFF_EK    13U
#define QN_M1_OFF_TS    (QN_M1_OFF_EK + QN_EK_LEN)              /* 1581: ts_enc */
#define QN_M1_OFF_TAG   (QN_M1_OFF_TS + QN_TS_LEN)              /* 1589: HMAC-SHA384[0..32) */
#define QN_M1_LEN       (QN_M1_OFF_TAG + QN_HS_MAC_LEN)         /* 1621 */

/* ── M2 (logical, 1,609 B) ────────────────────────────────────────── */
#define QN_M2_OFF_TYPE  0U
#define QN_M2_OFF_IDXR  1U
#define QN_M2_OFF_IDXI  5U
#define QN_M2_OFF_CT    9U
#define QN_M2_OFF_CONF  (QN_M2_OFF_CT + QN_CT_LEN)               /* 1577: HMAC-SHA384[0..32) */
#define QN_M2_LEN       (QN_M2_OFF_CONF + QN_HS_MAC_LEN)         /* 1609 */

/* ── Fragment: type(1) idx(4) frag(1) pid(8) data(n) MAC1(16) [MAC2(16)] ── */
#define QN_FRAG_OFF_TYPE  0U
#define QN_FRAG_OFF_IDX   1U
#define QN_FRAG_OFF_FRAG  5U
#define QN_FRAG_OFF_PID   6U
#define QN_FRAG_HDR_LEN   14U
#define QN_FRAG_COUNT     2U
#define QN_FRAG_MAX_DATA  ((QN_M1_LEN + 1U) / 2U)                       /* 811 */
#define QN_FRAG_MAX_LEN   (QN_FRAG_HDR_LEN + QN_FRAG_MAX_DATA + 2U * QN_MAC_LEN) /* 857 */

/* ── Cookie Reply: type(1) idx_I(4) nonce(16) AEAD(cookie)(32) = 53 B ── */
#define QN_CR_OFF_TYPE   0U
#define QN_CR_OFF_IDX    1U
#define QN_CR_OFF_NONCE  5U
#define QN_CR_NONCE_LEN  16U
#define QN_CR_OFF_BOX    (QN_CR_OFF_NONCE + QN_CR_NONCE_LEN)    /* 21 */
#define QN_CR_LEN        (QN_CR_OFF_BOX + QN_COOKIE_LEN + QN_TAG_LEN) /* 53 */

/* ── Transport: type(1) idx(4) ctr(8) AEAD(payload)(n+16) ──────────── */
#define QN_DATA_OFF_TYPE 0U
#define QN_DATA_OFF_IDX  1U
#define QN_DATA_OFF_CTR  5U
#define QN_DATA_HDR_LEN  13U
#define QN_DATA_MIN_LEN  (QN_DATA_HDR_LEN + QN_TAG_LEN)          /* 29: keepalive */
#define QN_MAX_PAYLOAD   1400U
#define QN_MAX_DATAGRAM  2048U

/* ── Timers and limits: WireGuard timers + IRTF CFRG AEAD usage limits
 *    (draft-irtf-cfrg-aead-limits-13 §5.2 for ChaCha20-Poly1305) ────────── */
#define QN_REKEY_AFTER_TIME_S      120ULL
#define QN_REJECT_AFTER_TIME_S     180ULL
#define QN_REKEY_TIMEOUT_S         5ULL
#define QN_REKEY_ATTEMPT_TIME_S    90ULL
#define QN_REKEY_ATTEMPTS          ((unsigned)(QN_REKEY_ATTEMPT_TIME_S / QN_REKEY_TIMEOUT_S)) /* 18 */
#define QN_REKEY_TIMEOUT_JITTER_MS 333U
#define QN_KEEPALIVE_TIMEOUT_S     10ULL
#define QN_INITIATIONS_PER_SECOND  50ULL   /* per-peer M1 flood limit (responder) */
#define QN_COOKIE_SECRET_LIFE_S    120ULL
#define QN_REKEY_AFTER_MESSAGES    (1ULL << 36)
#define QN_REJECT_AFTER_MESSAGES   (1ULL << 37)
#define QN_MAX_DECRYPT_FAILURES    (1ULL << 24)
#define QN_REPLAY_WINDOW_BITS      2048U
/* M1 timestamp freshness (responder replay state kept in memory only):
 * ts accepted in (max(last_ts, now - W), now + W]. Clocks within 30 s (NTP). */
#define QN_TS_WINDOW_S             30ULL

_Static_assert(QN_M1_LEN == 1621, "M1 size");
_Static_assert(QN_M2_LEN == 1609, "M2 size");
_Static_assert(QN_CR_LEN == 53, "Cookie Reply size");
_Static_assert(QN_FRAG_MAX_LEN == 857, "max fragment size");

#endif /* QN_WIRE_H */
