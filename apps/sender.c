/* SPDX-License-Identifier: Apache-2.0
 *
 * sender.c — Rempart2 initiator over UDP.
 *
 *   ./sender <address> <port> [-k psk.key] [-v]
 *
 * Performs the M1/M2 handshake, then sends every line read on stdin as an
 * encrypted transport packet and prints the server's echo. Sends an automatic
 * ping every -p seconds for the whole run (default 1 s on a terminal) and
 * rekeys after -r seconds (default 120 s, like WireGuard). Every session is
 * shown with the fingerprints of its ephemeral values and keys (qn_show.h).
 */
#include "config/qn_conf.h"
#include "core/qn_hostkey.h"
#include "config/qn_config.h"
#include "core/qn_peer.h"
#include "network/qn_udp.h"
#include "protocol/qn_cookie.h"
#include "protocol/qn_fragment.h"
#include "protocol/qn_handshake.h"
#include "protocol/qn_transport.h"
#include "util/qn_show.h"
#include "util/qn_util.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ECHO_TIMEOUT_MS 2000
#define MAX_COOKIE_ROUNDS 3U

static struct qn_peer     g_peer;
static unsigned           g_max_attempts = QN_REKEY_ATTEMPTS;
static struct qn_addr g_dst;
static int                g_fd = -1;
static long               g_ping_s = -1;              /* -1: default (1 s on a terminal) */
static unsigned           g_rekey_s = QN_REKEY_AFTER_TIME_S;
static unsigned           g_nsess;                    /* sessions established so far */
static char               g_ek_fp[QN_FP_HEX];         /* ek_e of the last M1 sent */
static volatile sig_atomic_t g_stop;

/* Ping in flight */
static uint64_t           g_ping_seq;
static uint64_t           g_ping_sent_ns;
static bool               g_ping_wait;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static void usage(void)
{
	fprintf(stderr,
	        "usage: sender -c client.conf [-p sec] [-r sec] [-a attempts] [-v]\n"
	        "       sender <address> <port> [-k psk.key] [-p sec] [-r sec] [-a attempts] [-v]   (tests)\n"
	        "  -c FILE  configuration ([Interface] PresharedKey or MasterKey, [Peer] Endpoint)\n"
	        "  -k FILE  PSK file (default %s)\n"
	        "  -p SEC   automatic ping period, 0 = off (default 1 on a terminal, else 0);\n"
	        "           with pings on, end of stdin does not stop the sender (Ctrl-C does)\n"
	        "  -r SEC   session renewal (rekey) period, 2..%llu (default %llu)\n"
	        "  -a N     handshake attempts before giving up (default %u = 90 s)\n"
	        "  -v       verbose\n", QN_DEFAULT_PSK_FILE,
	        (unsigned long long)QN_REKEY_AFTER_TIME_S, (unsigned long long)QN_REKEY_AFTER_TIME_S,
	        QN_REKEY_ATTEMPTS);
}

static int cookie_valid(uint64_t now)
{
	return g_peer.cookie_birth_ns &&
	       now - g_peer.cookie_birth_ns < QN_COOKIE_SECRET_LIFE_S * QN_NS_PER_SEC;
}

/* Data packet received (echo, or late packet on the previous session).
 * Returns 2 for a pong, 1 for another echo, 0 for a keepalive, -1 if rejected. */
static int handle_data(const uint8_t *pkt, size_t len)
{
	uint32_t idx;
	uint8_t payload[QN_MAX_DATAGRAM];

	if (qn_transport_peek_idx(pkt, len, &idx) != 0)
		return -1;
	struct qn_session *s = qn_peer_find_session(&g_peer, idx);
	if (!s)
		return -1;
	long n = qn_transport_open(s, pkt, len, payload, sizeof(payload));
	if (n < 0)
		return -1;
	int ret = n > 0;
	unsigned long long seq;
	char tail;
	if (n > 5 && n < 32 && memcmp(payload, "ping ", 5) == 0) {
		payload[n] = '\0';
		if (sscanf((const char *)payload + 5, "%llu%c", &seq, &tail) == 1) {
			if (g_ping_wait && seq == g_ping_seq) {
				g_ping_wait = false;
				fprintf(stderr, "%s[sender] pong %-5llu rtt %6.3f ms   session #%u (%08x, ctr %llu)%s\n",
				        qn_c(QN_C_PING), seq,
				        (double)(qn_now_mono_ns() - g_ping_sent_ns) / 1e6, g_nsess,
				        s->local_idx, (unsigned long long)g_peer.current.send_ctr,
				        qn_c(QN_C_RESET));
			} else {
				fprintf(stderr, "%s[sender] late pong %llu%s\n",
				        qn_c(QN_C_DIM), seq, qn_c(QN_C_RESET));
			}
			ret = 2;
		}
	}
	if (ret == 1)
		printf("echo: %.*s\n", (int)n, (const char *)payload);
	fflush(stdout);
	qn_memzero(payload, sizeof(payload));
	return ret;
}

static int send_m1(void)
{
	uint8_t m1[QN_M1_LEN];
	uint64_t now = qn_now_mono_ns();
	const uint8_t *cookie = cookie_valid(now) ? g_peer.cookie : NULL;
	size_t total = 0;

	int rc = qn_hs_create_m1(&g_peer.keys, &g_peer.hs, qn_now_realtime_ns(), m1);
	if (rc != QN_HS_OK) {
		qn_err("M1: %s", qn_hs_strerror(rc));
		return -1;
	}
	for (unsigned i = 0; i < QN_FRAG_COUNT; i++) {
		uint8_t f[QN_FRAG_MAX_LEN];
		struct qn_frag_view v;
		size_t fl = qn_frag_build(f, m1, QN_M1_LEN, i, g_peer.hs.idx_i,
		                          g_peer.keys.pid, g_peer.keys.mac1_i, cookie);
		if (i == 0)
			qn_fp(g_ek_fp, m1 + QN_M1_OFF_EK, QN_EK_LEN);
		if (i == 0 && qn_frag_parse(&v, f, fl) == 0)
			memcpy(g_peer.last_frag0_mac1, v.mac1, QN_MAC_LEN);  /* AD of a Cookie Reply */
		if (qn_udp_send(g_fd, &g_dst, f, fl) != 0) {
			qn_err("sendto failed");
			return -1;
		}
		total += fl;
	}
	qn_log("M1 sent: idx_I=%08x, %u B logical, %zu B on the wire in %u fragments%s",
	       g_peer.hs.idx_i, QN_M1_LEN, total, QN_FRAG_COUNT, cookie ? " (with MAC2)" : "");
	return 0;
}

static int handshake(void)
{
	uint8_t buf[QN_MAX_DATAGRAM];
	struct qn_reasm reasm;
	uint64_t t_start = qn_now_mono_ns();

	unsigned attempt = 0, cookie_rounds = 0;
	while (!g_stop && attempt < g_max_attempts && cookie_rounds <= MAX_COOKIE_ROUNDS) {
		if (send_m1() != 0)
			return -1;
		qn_reasm_clear(&reasm);
		/* Rekey-Timeout + random jitter in [0, 333] ms (WireGuard) */
		uint16_t jit;
		qn_random((uint8_t *)&jit, sizeof(jit));
		uint64_t deadline = qn_now_mono_ns() + QN_REKEY_TIMEOUT_S * QN_NS_PER_SEC +
		                    (uint64_t)(jit % (QN_REKEY_TIMEOUT_JITTER_MS + 1)) * 1000000ULL;
		bool retry = false;

		while (!retry && !g_stop) {
			uint64_t now = qn_now_mono_ns();
			if (now >= deadline)
				break;
			struct qn_addr src;
			ssize_t n = qn_udp_recv(g_fd, buf, sizeof(buf), &src,
			                        (int)((deadline - now) / 1000000ULL) + 1);
			if (n <= 0)
				continue;
			if (!qn_addr_equal(&src, &g_dst))
				continue;

			if (buf[0] == QN_TYPE_COOKIE) {
				uint8_t cookie[QN_COOKIE_LEN];
				uint32_t idx;
				if (qn_cookie_reply_open(cookie, &idx, buf, (size_t)n,
				                         g_peer.keys.cookie_key,
				                         g_peer.last_frag0_mac1) == 0 &&
				    idx == g_peer.hs.idx_i) {
					memcpy(g_peer.cookie, cookie, QN_COOKIE_LEN);
					g_peer.cookie_birth_ns = qn_now_mono_ns();
					fprintf(stderr, "[sender] server under load: cookie received, retrying\n");
					retry = true;
				}
				qn_memzero(cookie, sizeof(cookie));
				continue;
			}
			if (buf[0] == QN_TYPE_DATA) {
				handle_data(buf, (size_t)n);
				continue;
			}
			if (buf[0] != QN_TYPE_FRAGMENT)
				continue;

			struct qn_frag_view v;
			if (qn_frag_parse(&v, buf, (size_t)n) != 0 ||
			    memcmp(v.pid, g_peer.keys.pid, QN_PID_LEN) != 0 ||
			    v.idx != g_peer.hs.idx_i ||
			    !qn_frag_mac1_ok(&v, buf, g_peer.keys.mac1_r))
				continue;
			int r = qn_reasm_add(&reasm, &v, QN_M2_LEN, now);
			if (r < 0) {
				qn_reasm_clear(&reasm);
				continue;
			}
			if (r == 0)
				continue;

			struct qn_session sess;
			char ct_fp[QN_FP_HEX];
			qn_fp(ct_fp, reasm.buf + QN_M2_OFF_CT, QN_CT_LEN);
			int rc = qn_hs_consume_m2(&g_peer.keys, &g_peer.hs, reasm.buf, &sess);
			qn_reasm_clear(&reasm);
			if (rc != QN_HS_OK) {
				fprintf(stderr, "[sender] M2 rejected: %s\n", qn_hs_strerror(rc));
				continue;
			}
			uint64_t t_now = qn_now_mono_ns();
			double prev_age = g_peer.current.active ?
				(double)(t_now - g_peer.current.created_ns) / 1e9 : -1.0;
			qn_peer_rotate_in(&g_peer, &sess);
			qn_session_clear(&sess);

			/* Confirm to the responder (WireGuard: initiator speaks first) */
			uint8_t ka[QN_DATA_MIN_LEN];
			size_t kl = qn_transport_seal(&g_peer.current, NULL, 0, ka, sizeof(ka));
			if (kl)
				qn_udp_send(g_fd, &g_dst, ka, kl);

			char a[64];
			qn_show_session("sender", qn_addr_str(&g_dst, a), ++g_nsess, prev_age,
			                g_ek_fp, ct_fp, &g_peer.current);
			fprintf(stderr, "%s    handshake in %.2f ms%s\n", qn_c(QN_C_DIM),
			        (double)(t_now - t_start) / 1e6, qn_c(QN_C_RESET));
			return 0;
		}
		if (g_stop)
			break;
		if (retry) {
			cookie_rounds++;
		} else {
			attempt++;
			fprintf(stderr, "[sender] no answer (%u/%u)\n", attempt, g_max_attempts);
		}
	}
	qn_hs_initiator_clear(&g_peer.hs);
	qn_err("handshake failed");
	return -1;
}

static void wait_echo(void)
{
	uint8_t buf[QN_MAX_DATAGRAM];
	uint64_t deadline = qn_now_mono_ns() + ECHO_TIMEOUT_MS * 1000000ULL;

	for (;;) {
		uint64_t now = qn_now_mono_ns();
		if (now >= deadline) {
			fprintf(stderr, "[sender] no echo within %d ms\n", ECHO_TIMEOUT_MS);
			return;
		}
		struct qn_addr src;
		ssize_t n = qn_udp_recv(g_fd, buf, sizeof(buf), &src,
		                        (int)((deadline - now) / 1000000ULL) + 1);
		if (n > 0 && qn_addr_equal(&src, &g_dst) && buf[0] == QN_TYPE_DATA &&
		    handle_data(buf, (size_t)n) == 1)
			return;
	}
}

/* Packets already queued on the socket (pongs, late echoes) */
static void drain_socket(void)
{
	uint8_t buf[QN_MAX_DATAGRAM];
	struct qn_addr src;
	ssize_t n;
	while ((n = qn_udp_recv(g_fd, buf, sizeof(buf), &src, 0)) > 0)
		if (qn_addr_equal(&src, &g_dst) && buf[0] == QN_TYPE_DATA)
			handle_data(buf, (size_t)n);
}

/* Seal and send one payload on the current session, renewing it first if due.
 * *sent_ns (optional) = time of sending, after any renewal. */
static int send_payload(const uint8_t *p, size_t len, uint64_t *sent_ns)
{
	uint64_t now = qn_now_mono_ns();
	qn_peer_expire(&g_peer, now);
	if (qn_session_needs_rekey(&g_peer.current, now) ||
	    now - g_peer.current.created_ns >= (uint64_t)g_rekey_s * QN_NS_PER_SEC) {
		if (handshake() != 0)
			return -1;
	}

	uint8_t out[QN_MAX_DATAGRAM];
	if (sent_ns)
		*sent_ns = qn_now_mono_ns();
	size_t ol = qn_transport_seal(&g_peer.current, p, len, out, sizeof(out));
	if (!ol || qn_udp_send(g_fd, &g_dst, out, ol) != 0) {
		qn_err("send failed");
		return 0;
	}
	qn_log("sent %zu B payload in a %zu B datagram (ctr %llu)", len, ol,
	       (unsigned long long)(g_peer.current.send_ctr - 1));
	return 0;
}

static int send_ping(void)
{
	char p[32];
	if (g_ping_wait)
		fprintf(stderr, "%s[sender] ping %llu lost (no pong)%s\n",
		        qn_c(QN_C_BAD), (unsigned long long)g_ping_seq, qn_c(QN_C_RESET));
	int len = snprintf(p, sizeof(p), "ping %llu", (unsigned long long)++g_ping_seq);
	g_ping_wait = true;
	return send_payload((const uint8_t *)p, (size_t)len, &g_ping_sent_ns);
}

static int send_line(const char *line, size_t len)
{
	if (len == 0)
		return 0;
	if (send_payload((const uint8_t *)line, len, NULL) != 0)
		return -1;
	wait_echo();
	return 0;
}

int main(int argc, char **argv)
{
	const char *psk_file = QN_DEFAULT_PSK_FILE;
	const char *conf_file = NULL;

	const char *pos[3];
	int npos = 0;
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (strcmp(a, "-k") == 0 && i + 1 < argc) {
			psk_file = argv[++i];
		} else if (strcmp(a, "-c") == 0 && i + 1 < argc) {
			conf_file = argv[++i];
		} else if (strcmp(a, "-a") == 0 && i + 1 < argc) {
			long v = strtol(argv[++i], NULL, 10);
			if (v < 1 || v > 1000) {
				usage();
				return 1;
			}
			g_max_attempts = (unsigned)v;
		} else if (strcmp(a, "-p") == 0 && i + 1 < argc) {
			g_ping_s = strtol(argv[++i], NULL, 10);
			if (g_ping_s < 0 || g_ping_s > 3600) {
				usage();
				return 1;
			}
		} else if (strcmp(a, "-r") == 0 && i + 1 < argc) {
			long v = strtol(argv[++i], NULL, 10);
			if (v < 2 || v > (long)QN_REKEY_AFTER_TIME_S) {
				usage();
				return 1;
			}
			g_rekey_s = (unsigned)v;
		} else if (strcmp(a, "-v") == 0) {
			qn_verbose = true;
		} else if (strcmp(a, "-h") == 0) {
			usage();
			return 0;
		} else if (a[0] == '-') {
			usage();
			return 1;
		} else {
			if (npos < 3)
				pos[npos] = a;
			npos++;
		}
	}
	if (conf_file ? npos != 0 : npos != 2) {
		usage();
		return 1;
	}

	if (qn_crypto_init() != 0) {
		qn_err("leancrypto initialisation failed");
		return 1;
	}

	struct qn_peer_keys k;
	int rc;
	if (conf_file) {
		struct qn_conf_client *cf = malloc(sizeof(*cf));
		if (!cf || qn_conf_client_load(conf_file, cf) != 0) {
			free(cf);
			return 1;
		}
		if (qn_udp_resolve(&g_dst, cf->host, cf->port) != 0) {
			qn_err("cannot resolve %s:%s", cf->host, cf->port);
			rc = -1;
		} else {
			/* ClientID computed at every start-up, never read from a file */
			uint8_t id[QN_CLIENT_ID_LEN], psk[QN_PSK_LEN];
			char idhex[2 * QN_CLIENT_ID_LEN + 1];
			const char *used;
			rc = qn_client_id(id, QN_ID_AUTO, &used);
			if (rc == 0) {
				qn_hex_encode(idhex, id, sizeof(id));
				fprintf(stderr, "[sender] ClientID %s (from the %s)\n", idhex, used);
				if (cf->has_master) {
					/* same derivation as the server: psk_X = f(MasterKey, ServerID, ClientID, KeyGen) */
					rc = qn_psk_for_client(psk, cf->master, cf->server_id, id, cf->key_gen);
					if (rc == 0)
						rc = qn_peer_keys_derive(&k, psk);
					fprintf(stderr, "[sender] PSK derived from MasterKey and this ClientID\n");
				} else {
					rc = qn_peer_keys_derive(&k, cf->psk);
				}
			}
			qn_memzero(psk, sizeof(psk));
		}
		qn_conf_client_clear(cf);
		free(cf);
		if (rc != 0)
			return 1;
	} else {
		uint8_t psk[QN_PSK_LEN];
		if (qn_udp_resolve(&g_dst, pos[0], pos[1]) != 0) {
			qn_err("cannot resolve %s:%s", pos[0], pos[1]);
			return 1;
		}
		if (qn_psk_load(psk_file, psk) != 0)
			return 1;
		rc = qn_peer_keys_derive(&k, psk);
		qn_memzero(psk, sizeof(psk));
		if (rc != 0)
			return 1;
	}
	qn_peer_init(&g_peer, &k);
	qn_memzero(&k, sizeof(k));

	g_fd = qn_udp_open_client(&g_dst);
	if (g_fd < 0) {
		qn_err("cannot open UDP socket");
		return 1;
	}

	bool tty = isatty(STDIN_FILENO);
	if (g_ping_s < 0)
		g_ping_s = tty ? 1 : 0;
	qn_show_init();
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;      /* no SA_RESTART: poll() returns EINTR */
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	char a[64];
	fprintf(stderr, "[sender] %s -> %s  (ping %lds, renewal every %us)\n", QN_PROTOCOL_NAME,
	        qn_addr_str(&g_dst, a), g_ping_s, g_rekey_s);
	if (handshake() != 0)
		return 1;

	/* Line reader on top of poll(): stdin, the socket and the ping timer together */
	char line[QN_MAX_PAYLOAD + 1];
	size_t ll = 0;
	bool stdin_open = true;
	bool prompt = tty && g_ping_s == 0;
	uint64_t next_ping = qn_now_mono_ns();
	rc = 0;
	while (!g_stop && (stdin_open || g_ping_s > 0)) {
		if (prompt && stdin_open) {
			fputs("> ", stderr);
			fflush(stderr);
		}
		int timeout = -1;
		if (g_ping_s > 0) {
			uint64_t now = qn_now_mono_ns();
			timeout = next_ping > now ? (int)((next_ping - now) / 1000000ULL) + 1 : 0;
		}
		struct pollfd pf[2] = {
			{ .fd = stdin_open ? STDIN_FILENO : -1, .events = POLLIN },
			{ .fd = g_fd, .events = POLLIN },
		};
		int pr = poll(pf, 2, timeout);
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			qn_err("poll failed");
			rc = 1;
			break;
		}
		if (pf[1].revents & POLLIN)
			drain_socket();
		if (pf[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			ssize_t r = read(STDIN_FILENO, line + ll, sizeof(line) - ll);
			if (r <= 0) {
				if (r < 0 && errno == EINTR)
					continue;
				stdin_open = false;
				if (ll && send_line(line, ll) != 0) {
					rc = 1;
					break;
				}
				ll = 0;
				if (g_ping_s > 0)
					fprintf(stderr, "%s[sender] end of input, pings go on (Ctrl-C to stop)%s\n",
					        qn_c(QN_C_DIM), qn_c(QN_C_RESET));
			} else {
				ll += (size_t)r;
				char *nl;
				while ((nl = memchr(line, '\n', ll)) != NULL) {
					size_t len = (size_t)(nl - line);
					if (send_line(line, len) != 0) {
						rc = 1;
						goto out;
					}
					memmove(line, nl + 1, ll - len - 1);
					ll -= len + 1;
				}
				if (ll == sizeof(line)) {           /* line too long: send as is */
					if (send_line(line, ll) != 0) {
						rc = 1;
						break;
					}
					ll = 0;
				}
			}
		}
		if (g_ping_s > 0 && qn_now_mono_ns() >= next_ping) {
			unsigned nsess = g_nsess;
			if (send_ping() != 0) {
				rc = 1;
				break;
			}
			next_ping += (uint64_t)g_ping_s * QN_NS_PER_SEC;
			/* New session, or fell behind: pings restart from now, so that the
			 * renewal falls on a ping (every -r s, not -r + one period) */
			if (g_nsess != nsess || next_ping < qn_now_mono_ns())
				next_ping = qn_now_mono_ns() + (uint64_t)g_ping_s * QN_NS_PER_SEC;
		}
	}
out:
	if (g_stop)
		fprintf(stderr, "\n[sender] stopped after %u session(s), %llu ping(s)\n",
		        g_nsess, (unsigned long long)g_ping_seq);
	qn_memzero(line, sizeof(line));
	qn_peer_clear(&g_peer);
	close(g_fd);
	return rc;
}
