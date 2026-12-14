/* SPDX-License-Identifier: Apache-2.0
 *
 * keygen.c — Key generation.
 *
 *   rempart2-keygen master                              print a new MasterKey (64 hex)
 *   rempart2-keygen server-id                           print a new ServerID (32 hex)
 *   rempart2-keygen client <server.conf> <ClientID> [name]
 *                                                       add [Peer] (KeyGen = 1) to server.conf
 *                                                       and print the client PSK (64 hex)
 *   rempart2-keygen rotate <server.conf> <ClientID>     increment KeyGen for ClientID in
 *                                                       server.conf and print the new PSK
 *   rempart2-keygen [file]                              pairwise PSK file (tests, default psk.key)
 *
 * Secrets go to stdout: redirect them to a 0600 file or pipe them, never to a terminal log.
 */
#include "config/qn_conf.h"
#include "config/qn_config.h"
#include "core/qn_peer.h"
#include "util/qn_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int usage(void)
{
	fprintf(stderr,
	        "usage: rempart2-keygen master\n"
	        "       rempart2-keygen server-id\n"
	        "       rempart2-keygen client <server.conf> <ClientID> [name]\n"
	        "       rempart2-keygen rotate <server.conf> <ClientID>\n"
	        "       rempart2-keygen [psk-file]          (tests, default %s)\n",
	        QN_DEFAULT_PSK_FILE);
	return 1;
}

static int cmd_random_hex(size_t nbytes)
{
	uint8_t m[QN_MASTER_LEN];
	char hex[2 * QN_MASTER_LEN + 1];

	qn_random(m, nbytes);
	qn_hex_encode(hex, m, nbytes);
	printf("%s\n", hex);
	qn_memzero(m, sizeof(m));
	qn_memzero(hex, sizeof(hex));
	return fflush(stdout) == 0 ? 0 : 1;
}

static int cmd_client(const char *conf, const char *id_hex, const char *name)
{
	struct qn_conf_server *c = malloc(sizeof(*c));
	uint8_t id[QN_CLIENT_ID_LEN], psk[QN_PSK_LEN];
	char hex[2 * QN_PSK_LEN + 1];
	int rc = 1;

	if (!c)
		return 1;
	if (strlen(id_hex) != 2 * QN_CLIENT_ID_LEN || qn_hex_decode(id, sizeof(id), id_hex) != 0) {
		qn_err("ClientID: expected %u hex characters", 2 * QN_CLIENT_ID_LEN);
		goto out;
	}
	if (qn_conf_server_load_for_enrol(conf, c) != 0 ||
	    qn_psk_for_client(psk, c->master, c->server_id, id, 1) != 0 ||
	    qn_conf_server_add_peer(conf, id, name) != 0)
		goto out;
	qn_hex_encode(hex, psk, sizeof(psk));
	printf("%s\n", hex);
	fprintf(stderr, "[Peer] ClientID = %s (KeyGen = 1) added to %s\n", id_hex, conf);
	rc = fflush(stdout) == 0 ? 0 : 1;
out:
	qn_memzero(psk, sizeof(psk));
	qn_memzero(hex, sizeof(hex));
	qn_conf_server_clear(c);
	free(c);
	return rc;
}

static int cmd_rotate(const char *conf, const char *id_hex)
{
	struct qn_conf_server *c = malloc(sizeof(*c));
	uint8_t id[QN_CLIENT_ID_LEN], psk[QN_PSK_LEN];
	char hex[2 * QN_PSK_LEN + 1];
	uint32_t new_gen = 0;
	int rc = 1;

	if (!c)
		return 1;
	if (strlen(id_hex) != 2 * QN_CLIENT_ID_LEN || qn_hex_decode(id, sizeof(id), id_hex) != 0) {
		qn_err("ClientID: expected %u hex characters", 2 * QN_CLIENT_ID_LEN);
		goto out;
	}
	if (qn_conf_server_rotate_peer(conf, id, &new_gen) != 0 ||
	    qn_conf_server_load(conf, c) != 0 ||
	    qn_psk_for_client(psk, c->master, c->server_id, id, new_gen) != 0)
		goto out;
	qn_hex_encode(hex, psk, sizeof(psk));
	printf("%s\n", hex);
	fprintf(stderr, "[Peer] ClientID = %s rotated to KeyGen = %u in %s\n", id_hex, new_gen, conf);
	rc = fflush(stdout) == 0 ? 0 : 1;
out:
	qn_memzero(psk, sizeof(psk));
	qn_memzero(hex, sizeof(hex));
	qn_conf_server_clear(c);
	free(c);
	return rc;
}

static int cmd_pairwise(const char *path)
{
	uint8_t psk[QN_PSK_LEN];
	struct qn_peer_keys k;
	char pid[2 * QN_PID_LEN + 1];

	if (qn_psk_generate(path) != 0)
		return 1;
	if (qn_psk_load(path, psk) != 0 || qn_peer_keys_derive(&k, psk) != 0)
		return 1;
	qn_hex_encode(pid, k.pid, QN_PID_LEN);
	qn_memzero(psk, sizeof(psk));
	qn_memzero(&k, sizeof(k));
	printf("PSK written to %s (mode 0600), pid %s\n", path, pid);
	return 0;
}

int main(int argc, char **argv)
{
	if (qn_crypto_init() != 0)
		return 1;
	if (argc == 2 && strcmp(argv[1], "master") == 0)
		return cmd_random_hex(QN_MASTER_LEN);
	if (argc == 2 && strcmp(argv[1], "server-id") == 0)
		return cmd_random_hex(QN_SERVER_ID_LEN);
	if ((argc == 4 || argc == 5) && strcmp(argv[1], "client") == 0)
		return cmd_client(argv[2], argv[3], argc == 5 ? argv[4] : NULL);
	if (argc == 4 && strcmp(argv[1], "rotate") == 0)
		return cmd_rotate(argv[2], argv[3]);
	if (argc == 1)
		return cmd_pairwise(QN_DEFAULT_PSK_FILE);
	if (argc == 2 && argv[1][0] != '-' && strcmp(argv[1], "client") != 0 &&
	    strcmp(argv[1], "rotate") != 0)
		return cmd_pairwise(argv[1]);
	return usage();
}
