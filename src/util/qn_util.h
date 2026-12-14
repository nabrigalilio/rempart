/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_util.h — Endianness helpers, clocks, hex, logging.
 */
#ifndef QN_UTIL_H
#define QN_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

static inline void qn_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static inline uint32_t qn_get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void qn_put_le64(uint8_t *p, uint64_t v)
{
	for (int i = 0; i < 8; i++)
		p[i] = (uint8_t)(v >> (8 * i));
}

static inline uint64_t qn_get_le64(const uint8_t *p)
{
	uint64_t v = 0;
	for (int i = 7; i >= 0; i--)
		v = (v << 8) | p[i];
	return v;
}

static inline void qn_put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}

static inline void qn_put_be64(uint8_t *p, uint64_t v)
{
	for (int i = 0; i < 8; i++)
		p[i] = (uint8_t)(v >> (56 - 8 * i));
}

/* Wall clock (handshake timestamp), nanoseconds since 1970-01-01 UTC */
uint64_t qn_now_realtime_ns(void);
/* Monotonic clock (timers, session age), nanoseconds */
uint64_t qn_now_mono_ns(void);

#define QN_NS_PER_SEC 1000000000ULL

/* Hex: decode exactly outlen bytes (2*outlen hex chars, optional trailing
 * whitespace). Returns 0 on success, -1 on error. */
int  qn_hex_decode(uint8_t *out, size_t outlen, const char *hex);
void qn_hex_encode(char *out /* 2*len+1 */, const uint8_t *in, size_t len);

extern bool qn_verbose;
void qn_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void qn_err(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif /* QN_UTIL_H */
