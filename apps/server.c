/* SPDX-License-Identifier: Apache-2.0
 *
 * server.c — Rempart2 responder over UDP.
 *
 *   ./server <port> [-k psk.key]... [-L] [-v]
 *
 * Accepts handshakes from every peer whose PSK is given with -k (one file per
 * peer, default psk.key), prints the received messages and echoes them back
 * on the encrypted session.
 *   -L  behave as "under load": every handshake fragment must carry a valid
 *       MAC2 (cookie), otherwise a Cookie Reply is sent.
 */
#include "config/qn_conf.h"
#include "config/qn_config.h"
#include "core/qn_peer.h"
#include "network/qn_udp.h"
#include "protocol/qn_cookie.h"
#include "protocol/qn_fragment.h"
#include "protocol/qn_handshake.h"
#include "protocol/qn_transport.h"
#include "util/qn_show.h"
#include "util/qn_util.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct srv_peer {
	struct qn_peer     p;
	struct qn_addr ep;
	bool               has_ep;
	char               label[64];                   /* Name, or pid in hex */
	unsigned           nsess;                       /* sessions confirmed so far */
};

static struct srv_peer           g_peers[QN_MAX_PEERS];
static size_t                    g_npeers;
static struct qn_cookie_checker  g_cookies;
static bool                      g_under_load;
static int                       g_fd = -1;
static volatile sig_atomic_t     g_stop;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static void usage(void)
{
	fprintf(stderr,
	        "usage: server -c server.conf [-v]\n"
	        "       server <port> [-k psk.key]... [-L] [-v]   (tests)\n"
	        "  -c FILE  configuration ([Interface] ListenPort/MasterKey, [Peer] ClientID)\n"
	        "  -k FILE  PSK file of an authorised peer (repeatable, default %s)\n"
	        "  -L       under-load mode: require cookies (MAC2)\n"
	        "  -v       verbose\n", QN_DEFAULT_PSK_FILE);
}

static struct srv_peer *peer_by_pid(const uint8_t *pid)
{
	for (size_t i = 0; i < g_npeers; i++)
		if (memcmp(g_peers[i].p.keys.pid, pid, QN_PID_LEN) == 0)   /* pid is public */
			return &g_peers[i];
	return NULL;
}

static struct srv_peer *peer_by_idx(uint32_t idx, struct qn_session **s)
{
	for (size_t i = 0; i < g_npeers; i++) {
		*s = qn_peer_find_session(&g_peers[i].p, idx);
		if (*s)
			return &g_peers[i];
	}
	return NULL;
}

static uint32_t fresh_index(void)
{
	uint32_t idx;
	struct qn_session *s;
	do {
		qn_random((uint8_t *)&idx, sizeof(idx));
	} while (peer_by_idx(idx, &s) != NULL);
	return idx;
}

static void handle_fragment(const uint8_t *pkt, size_t len, const struct qn_addr *src)
{
	struct qn_frag_view v;
	char a[64];
	uint64_t now = qn_now_mono_ns();

	if (qn_frag_parse(&v, pkt, len) != 0)
		return;
	struct srv_peer *sp = peer_by_pid(v.pid);
	if (!sp) {
		qn_log("fragment from %s: unknown pid, dropped", qn_addr_str(src, a));
		return;
	}
	/* 1. MAC1 (PSK holder) before anything else */
	if (!qn_frag_mac1_ok(&v, pkt, sp->p.keys.mac1_i)) {
		qn_log("fragment from %s: bad MAC1, dropped", qn_addr_str(src, a));
		return;
	}
	/* 2. MAC2 (address ownership) when under load */
	if (g_under_load) {
		uint8_t ab[QN_ADDR_BYTES_MAX], cookie[QN_COOKIE_LEN];
		size_t al = qn_addr_bytes(src, ab);
		qn_cookie_compute(&g_cookies, ab, al, now, cookie);
		if (!qn_frag_mac2_ok(&v, pkt, cookie)) {
			if (v.number == 0) {
				uint8_t cr[QN_CR_LEN];
				if (qn_cookie_reply_build(cr, v.idx, cookie, sp->p.keys.cookie_key, v.mac1))
					qn_udp_send(g_fd, src, cr, sizeof(cr));
				qn_log("under load: Cookie Reply (%u B) sent to %s", QN_CR_LEN,
				       qn_addr_str(src, a));
			}
			qn_memzero(cookie, sizeof(cookie));
			return;
		}
		qn_memzero(cookie, sizeof(cookie));
	}

	/* 3. Reassembly */
	int r = qn_reasm_add(&sp->p.reasm, &v, QN_M1_LEN, now);
	if (r < 0) {
		qn_reasm_clear(&sp->p.reasm);
		return;
	}
	if (r == 0)
		return;

	/* 4. Per-peer flood limit (WireGuard INITIATIONS_PER_SECOND), before ML-KEM */
	if (qn_peer_m1_flood(&sp->p, now)) {
		qn_reasm_clear(&sp->p.reasm);
		qn_log("peer %s: M1 flood limit, dropped", sp->label);
		return;
	}

	/* 5. M1 complete: verify and answer with M2 */
	uint8_t m2[QN_M2_LEN];
	struct qn_session sess;
	char ek_fp[QN_FP_HEX], ct_fp[QN_FP_HEX];
	qn_fp(ek_fp, sp->p.reasm.buf + QN_M1_OFF_EK, QN_EK_LEN);
	uint64_t t0 = qn_now_mono_ns();
	/* Replay state in memory only: last ts per peer + 30 s freshness window */
	int rc = qn_hs_consume_m1_fresh(&sp->p.keys, sp->p.reasm.buf, &sp->p.last_ts,
	                                qn_now_realtime_ns(), fresh_index(), m2, &sess);
	qn_reasm_clear(&sp->p.reasm);
	if (rc != QN_HS_OK) {
		fprintf(stderr, "%s[server] M1 from %s rejected: %s%s\n", qn_c(QN_C_BAD),
		        qn_addr_str(src, a), qn_hs_strerror(rc), qn_c(QN_C_RESET));
		return;
	}

	sp->p.last_m1_ns = now;
	qn_session_clear(&sp->p.pending);
	sp->p.pending = sess;
	qn_session_clear(&sess);

	for (unsigned i = 0; i < QN_FRAG_COUNT; i++) {
		uint8_t f[QN_FRAG_MAX_LEN];
		size_t fl = qn_frag_build(f, m2, QN_M2_LEN, i, sp->p.pending.remote_idx,
		                          sp->p.keys.pid, sp->p.keys.mac1_r, NULL);
		qn_udp_send(g_fd, src, f, fl);
	}
	qn_fp(ct_fp, m2 + QN_M2_OFF_CT, QN_CT_LEN);
	qn_memzero(m2, sizeof(m2));
	fprintf(stderr, "[server] handshake with peer %s at %s: M1 ok, M2 sent (%.2f ms)\n",
	        sp->label, qn_addr_str(src, a), (double)(qn_now_mono_ns() - t0) / 1e6);
	double prev_age = sp->p.current.active ?
		(double)(now - sp->p.current.created_ns) / 1e9 : -1.0;
	qn_show_session("server", sp->label, sp->nsess + 1, prev_age, ek_fp, ct_fp, &sp->p.pending);
}

static void handle_data(const uint8_t *pkt, size_t len, const struct qn_addr *src)
{
	uint32_t idx;
	struct qn_session *s;
	uint8_t payload[QN_MAX_DATAGRAM];
	char a[64];

	if (qn_transport_peek_idx(pkt, len, &idx) != 0)
		return;
	struct srv_peer *sp = peer_by_idx(idx, &s);
	if (!sp)
		return;

	long n = qn_transport_open(s, pkt, len, payload, sizeof(payload));
	if (n < 0) {
		qn_log("data from %s: authentication/replay failure", qn_addr_str(src, a));
		return;
	}

	/* First packet on the pending session confirms the initiator */
	if (s == &sp->p.pending) {
		qn_peer_rotate_in(&sp->p, &sp->p.pending);
		memset(&sp->p.pending, 0, sizeof(sp->p.pending));
		s = &sp->p.current;
		sp->nsess++;
		fprintf(stderr, "%s[server] peer %s confirmed, session #%u (%08x) active%s\n",
		        qn_c(QN_C_NEW), sp->label, sp->nsess, s->local_idx, qn_c(QN_C_RESET));
	}
	sp->ep = *src;           /* roaming: endpoint follows authenticated packets */
	sp->has_ep = true;

	if (n == 0) {
		qn_log("keepalive from %s", sp->label);
		return;
	}

	if (n > 5 && memcmp(payload, "ping ", 5) == 0)
		fprintf(stderr, "%s[%s] %.*s   session #%u (%08x)%s\n", qn_c(QN_C_PING), sp->label,
		        (int)n, (const char *)payload, sp->nsess, s->local_idx, qn_c(QN_C_RESET));
	else
		printf("[%s] %.*s\n", sp->label, (int)n, (const char *)payload);
	fflush(stdout);

	uint8_t out[QN_MAX_DATAGRAM];
	size_t ol = qn_transport_seal(s, payload, (size_t)n, out, sizeof(out));
	if (ol)
		qn_udp_send(g_fd, &sp->ep, out, ol);
	qn_memzero(payload, (size_t)n);
}

int main(int argc, char **argv)
{
	const char *psk_files[QN_MAX_PEERS];
	size_t nfiles = 0;
	const char *conf_file = NULL;
	static struct qn_conf_server cf;

	const char *pos[3];
	int npos = 0;
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (strcmp(a, "-k") == 0 && i + 1 < argc) {
			if (nfiles == QN_MAX_PEERS) {
				qn_err("at most %u peers", QN_MAX_PEERS);
				return 1;
			}
			psk_files[nfiles++] = argv[++i];
		} else if (strcmp(a, "-c") == 0 && i + 1 < argc) {
			conf_file = argv[++i];
		} else if (strcmp(a, "-L") == 0) {
			g_under_load = true;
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
	if (conf_file ? (npos != 0 || nfiles != 0) : npos != 1) {
		usage();
		return 1;
	}
	qn_show_init();
	if (qn_crypto_init() != 0) {
		qn_err("leancrypto initialisation failed");
		return 1;
	}

	long port;
	if (conf_file) {
		if (qn_conf_server_load(conf_file, &cf) != 0)
			return 1;
		port = cf.listen_port;
		g_under_load = g_under_load || cf.under_load;
		/* psk_X derived once, at start-up, for every listed ClientID */
		for (size_t i = 0; i < cf.npeers; i++) {
			uint8_t psk[QN_PSK_LEN];
			struct qn_peer_keys k;
			int rc = qn_psk_for_client(psk, cf.master, cf.server_id,
			                           cf.peers[i].client_id, cf.peers[i].key_gen);
			if (rc == 0)
				rc = qn_peer_keys_derive(&k, psk);
			qn_memzero(psk, sizeof(psk));
			if (rc != 0 || peer_by_pid(k.pid)) {
				qn_err("%s: cannot derive the key of peer %zu", conf_file, i + 1);
				return 1;
			}
			qn_peer_init(&g_peers[g_npeers].p, &k);
			qn_memzero(&k, sizeof(k));
			if (cf.peers[i].name[0])
				snprintf(g_peers[g_npeers].label, sizeof(g_peers[0].label), "%s", cf.peers[i].name);
			else
				qn_hex_encode(g_peers[g_npeers].label, g_peers[g_npeers].p.keys.pid, QN_PID_LEN);
			fprintf(stderr, "[server] peer %s loaded from %s\n", g_peers[g_npeers].label, conf_file);
			g_npeers++;
		}
		qn_memzero(cf.master, sizeof(cf.master));   /* only the psk_X are kept */
	} else {
		char *end;
		port = strtol(pos[0], &end, 10);
		if (*end || port <= 0 || port > 65535) {
			qn_err("invalid port %s", pos[0]);
			return 1;
		}
		if (nfiles == 0)
			psk_files[nfiles++] = QN_DEFAULT_PSK_FILE;
		for (size_t i = 0; i < nfiles; i++) {
			uint8_t psk[QN_PSK_LEN];
			struct qn_peer_keys k;
			if (qn_psk_load(psk_files[i], psk) != 0)
				return 1;
			int rc = qn_peer_keys_derive(&k, psk);
			qn_memzero(psk, sizeof(psk));
			if (rc != 0)
				return 1;
			if (peer_by_pid(k.pid)) {
				qn_err("%s: duplicate PSK", psk_files[i]);
				return 1;
			}
			qn_peer_init(&g_peers[g_npeers].p, &k);
			qn_hex_encode(g_peers[g_npeers].label, k.pid, QN_PID_LEN);
			qn_memzero(&k, sizeof(k));
			fprintf(stderr, "[server] peer %s loaded from %s\n",
			        g_peers[g_npeers].label, psk_files[i]);
			g_npeers++;
		}
	}

	g_fd = qn_udp_open_server((uint16_t)port);
	if (g_fd < 0) {
		qn_err("cannot bind UDP port %ld", port);
		return 1;
	}

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	fprintf(stderr, "[server] %s listening on udp/%ld%s\n", QN_PROTOCOL_NAME, port,
	        g_under_load ? " (under-load mode: cookies required)" : "");

	uint8_t buf[QN_MAX_DATAGRAM];
	while (!g_stop) {
		struct qn_addr src;
		ssize_t n = qn_udp_recv(g_fd, buf, sizeof(buf), &src, 1000);
		uint64_t now = qn_now_mono_ns();
		for (size_t i = 0; i < g_npeers; i++)
			qn_peer_expire(&g_peers[i].p, now);
		if (n <= 0)
			continue;

		if ((buf[0] & ~QN_TYPE_FLAG_MAC2) == QN_TYPE_FRAGMENT)
			handle_fragment(buf, (size_t)n, &src);
		else if (buf[0] == QN_TYPE_DATA)
			handle_data(buf, (size_t)n, &src);
		/* anything else: silently dropped */
	}

	for (size_t i = 0; i < g_npeers; i++)
		qn_peer_clear(&g_peers[i].p);
	close(g_fd);
	fprintf(stderr, "[server] stopped\n");
	return 0;
}
