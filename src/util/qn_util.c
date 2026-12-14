/* SPDX-License-Identifier: Apache-2.0 */
#include "util/qn_util.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <time.h>

bool qn_verbose = false;

static uint64_t clock_ns(clockid_t id)
{
	struct timespec ts;
	clock_gettime(id, &ts);
	return (uint64_t)ts.tv_sec * QN_NS_PER_SEC + (uint64_t)ts.tv_nsec;
}

uint64_t qn_now_realtime_ns(void) { return clock_ns(CLOCK_REALTIME); }
uint64_t qn_now_mono_ns(void)     { return clock_ns(CLOCK_MONOTONIC); }

static int hexval(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

int qn_hex_decode(uint8_t *out, size_t outlen, const char *hex)
{
	for (size_t i = 0; i < outlen; i++) {
		int hi = hexval(hex[2 * i]);
		int lo = (hi < 0) ? -1 : hexval(hex[2 * i + 1]);
		if (hi < 0 || lo < 0)
			return -1;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	for (const char *p = hex + 2 * outlen; *p; p++)
		if (!isspace((unsigned char)*p))
			return -1;
	return 0;
}

void qn_hex_encode(char *out, const uint8_t *in, size_t len)
{
	static const char d[] = "0123456789abcdef";
	for (size_t i = 0; i < len; i++) {
		out[2 * i] = d[in[i] >> 4];
		out[2 * i + 1] = d[in[i] & 0x0f];
	}
	out[2 * len] = '\0';
}

void qn_log(const char *fmt, ...)
{
	if (!qn_verbose)
		return;
	va_list ap;
	va_start(ap, fmt);
	fputs("[qn] ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

void qn_err(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fputs("[qn] error: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}
