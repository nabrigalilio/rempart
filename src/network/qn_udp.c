/* SPDX-License-Identifier: Apache-2.0 */
#include "network/qn_udp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int qn_udp_open_server(uint16_t port)
{
	int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;

	int off = 0;
	setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));

	struct sockaddr_in6 a;
	memset(&a, 0, sizeof(a));
	a.sin6_family = AF_INET6;
	a.sin6_addr = in6addr_any;
	a.sin6_port = htons(port);
	if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int qn_udp_open_client(const struct qn_addr *dst)
{
	return socket(dst->ss.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
}

int qn_udp_resolve(struct qn_addr *out, const char *host, const char *port)
{
	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	if (getaddrinfo(host, port, &hints, &res) != 0 || !res)
		return -1;
	if (res->ai_addrlen > sizeof(out->ss)) {
		freeaddrinfo(res);
		return -1;
	}
	memset(out, 0, sizeof(*out));
	memcpy(&out->ss, res->ai_addr, res->ai_addrlen);
	out->len = res->ai_addrlen;
	freeaddrinfo(res);
	return 0;
}

int qn_udp_send(int fd, const struct qn_addr *dst, const uint8_t *buf, size_t len)
{
	ssize_t n;
	do {
		n = sendto(fd, buf, len, 0, (const struct sockaddr *)&dst->ss, dst->len);
	} while (n < 0 && errno == EINTR);
	return n == (ssize_t)len ? 0 : -1;
}

ssize_t qn_udp_recv(int fd, uint8_t *buf, size_t cap, struct qn_addr *src, int timeout_ms)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	int r = poll(&p, 1, timeout_ms);
	if (r < 0)
		return errno == EINTR ? 0 : -1;    /* signal: let the caller check its stop flag */
	if (r == 0)
		return 0;

	src->len = sizeof(src->ss);
	ssize_t n = recvfrom(fd, buf, cap, 0, (struct sockaddr *)&src->ss, &src->len);
	if (n < 0)
		return errno == EINTR || errno == EAGAIN ? 0 : -1;
	if (src->ss.ss_family != AF_INET && src->ss.ss_family != AF_INET6)
		return 0;
	return n;
}

/* Address + port in network order; IPv4-mapped IPv6 reduced to IPv4 */
static size_t raw_bytes(const struct qn_addr *a, uint8_t out[QN_ADDR_BYTES_MAX])
{
	if (a->ss.ss_family == AF_INET) {
		const struct sockaddr_in *s = (const struct sockaddr_in *)&a->ss;
		memcpy(out, &s->sin_addr, 4);
		memcpy(out + 4, &s->sin_port, 2);
		return 6;
	}
	const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&a->ss;
	if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
		memcpy(out, s6->sin6_addr.s6_addr + 12, 4);
		memcpy(out + 4, &s6->sin6_port, 2);
		return 6;
	}
	memcpy(out, &s6->sin6_addr, 16);
	memcpy(out + 16, &s6->sin6_port, 2);
	return 18;
}

size_t qn_addr_bytes(const struct qn_addr *a, uint8_t out[QN_ADDR_BYTES_MAX])
{
	return raw_bytes(a, out);
}

const char *qn_addr_str(const struct qn_addr *a, char buf[64])
{
	char ip[INET6_ADDRSTRLEN];
	uint16_t port;

	if (a->ss.ss_family == AF_INET) {
		const struct sockaddr_in *s = (const struct sockaddr_in *)&a->ss;
		inet_ntop(AF_INET, &s->sin_addr, ip, sizeof(ip));
		port = ntohs(s->sin_port);
		snprintf(buf, 64, "%s:%u", ip, (unsigned)port);
	} else {
		const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&a->ss;
		inet_ntop(AF_INET6, &s6->sin6_addr, ip, sizeof(ip));
		port = ntohs(s6->sin6_port);
		snprintf(buf, 64, "[%s]:%u", ip, (unsigned)port);
	}
	return buf;
}

int qn_addr_equal(const struct qn_addr *a, const struct qn_addr *b)
{
	uint8_t x[QN_ADDR_BYTES_MAX], y[QN_ADDR_BYTES_MAX];
	size_t lx = raw_bytes(a, x), ly = raw_bytes(b, y);
	return lx == ly && memcmp(x, y, lx) == 0;
}
