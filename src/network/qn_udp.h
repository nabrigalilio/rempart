/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_udp.h — UDP socket helpers (IPv4 and IPv6).
 *
 * The server socket is dual-stack (AF_INET6 with IPV6_V6ONLY = 0): IPv4 peers
 * appear as IPv4-mapped IPv6 addresses (::ffff:a.b.c.d).
 */
#ifndef QN_UDP_H
#define QN_UDP_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#define QN_ADDR_BYTES_MAX 18U   /* IPv6 (16) || port (2), network order */

struct qn_addr {
	struct sockaddr_storage ss;
	socklen_t               len;
};

/* Dual-stack socket bound to [::]:port (port 0 = ephemeral). Returns fd or -1. */
int     qn_udp_open_server(uint16_t port);
/* Socket of the same family as dst, bound to an ephemeral port. */
int     qn_udp_open_client(const struct qn_addr *dst);
/* Resolve host / port (numeric or name, IPv4 or IPv6). 0 on success. */
int     qn_udp_resolve(struct qn_addr *out, const char *host, const char *port);
int     qn_udp_send(int fd, const struct qn_addr *dst, const uint8_t *buf, size_t len);
/* Wait up to timeout_ms (-1 = forever). Returns bytes, 0 on timeout, -1 on error. */
ssize_t qn_udp_recv(int fd, uint8_t *buf, size_t cap, struct qn_addr *src, int timeout_ms);

/* Canonical address bytes for the cookie (IPv4-mapped addresses are reduced
 * to IPv4 so a peer gets the same cookie on both stacks). Returns length. */
size_t      qn_addr_bytes(const struct qn_addr *a, uint8_t out[QN_ADDR_BYTES_MAX]);
const char *qn_addr_str(const struct qn_addr *a, char buf[64]);
int         qn_addr_equal(const struct qn_addr *a, const struct qn_addr *b);

#endif /* QN_UDP_H */
