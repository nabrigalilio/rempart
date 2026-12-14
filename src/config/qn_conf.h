/* SPDX-License-Identifier: Apache-2.0
 *
 * qn_conf.h — WireGuard-style configuration files ([Interface] / [Peer]).
 *
 * Strict parser: the file must be a regular file of mode 0600 (no group/other
 * bits); unknown keys, sections or malformed lines abort the start-up.
 * Keys are case-insensitive, '#' starts a comment, blank lines are ignored.
 *
 * server.conf                          client.conf
 *   [Interface]                          [Interface]
 *   ListenPort = 51820                   PresharedKey = <64 hex>   psk of this client
 *   MasterKey  = <64 hex>                  or
 *   ServerID   = <32 hex> (optional)     MasterKey    = <64 hex>   psk derived at start-up
 *   UnderLoad  = false                   ServerID     = <32 hex>   (optional, with MasterKey)
 *                                        KeyGen       = 1          (optional, with MasterKey)
 *   [Peer]            (one per client)   [Peer]
 *   Name     = alice  (optional)         Endpoint = host:port
 *   ClientID = <32 hex>
 *   KeyGen   = 1      (optional, >= 1)
 * client.conf holds exactly one of PresharedKey, MasterKey, and no ClientID:
 * the sender computes its ClientID at start-up (qn_hostkey.h).
 */
#ifndef QN_CONF_H
#define QN_CONF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config/qn_config.h"

#define QN_CLIENT_ID_LEN   16U
#define QN_SERVER_ID_LEN   16U
#define QN_MASTER_LEN      32U
#define QN_CONF_STR_MAX    256U

struct qn_conf_server {
	uint16_t listen_port;
	uint8_t  master[QN_MASTER_LEN];
	bool     has_server_id;
	uint8_t  server_id[QN_SERVER_ID_LEN];  /* 0^16 if omitted */
	bool     under_load;
	size_t   npeers;
	struct {
		uint8_t  client_id[QN_CLIENT_ID_LEN];
		uint32_t key_gen;                      /* >= 1, default 1 */
		char     name[64];
	} peers[QN_MAX_PEERS];
};

struct qn_conf_client {
	bool     has_psk;                      /* PresharedKey */
	uint8_t  psk[QN_PSK_LEN];
	bool     has_master;                   /* MasterKey: psk = qn_psk_for_client(...) */
	uint8_t  master[QN_MASTER_LEN];
	uint8_t  server_id[QN_SERVER_ID_LEN];  /* 0^16 if omitted */
	uint32_t key_gen;                      /* >= 1, default 1 */
	char     host[QN_CONF_STR_MAX];
	char     port[8];
};

/* Return 0 on success; errors are logged with the line number. On error the
 * structure is erased. Call qn_conf_*_clear() once the secrets are consumed. */
int  qn_conf_server_load(const char *path, struct qn_conf_server *c);
int  qn_conf_client_load(const char *path, struct qn_conf_client *c);
/* Same as qn_conf_server_load but accepts a file without [Peer] (first enrolment). */
int  qn_conf_server_load_for_enrol(const char *path, struct qn_conf_server *c);
void qn_conf_server_clear(struct qn_conf_server *c);
void qn_conf_client_clear(struct qn_conf_client *c);

/* psk_X = ExpandLabel(HKDF-Extract("rp2 master", master), "client psk",
 *                     server_id || client_id || le32(key_gen), 32)
 * RFC 9257 §4.2 / RFC 9258 context binding + per-client revocation via key_gen. */
int  qn_psk_for_client(uint8_t psk[QN_PSK_LEN], const uint8_t master[QN_MASTER_LEN],
                       const uint8_t server_id[QN_SERVER_ID_LEN],
                       const uint8_t client_id[QN_CLIENT_ID_LEN], uint32_t key_gen);

/* Append "[Peer]\nClientID = <hex>\nKeyGen = 1\n" to a server configuration (mode kept 0600).
 * Refuses a ClientID already present. */
int  qn_conf_server_add_peer(const char *path, const uint8_t client_id[QN_CLIENT_ID_LEN],
                             const char *name);

/* Increment KeyGen for an enrolled ClientID in server.conf (atomic rewrite, mode 0600)
 * so the old PSK is revoked without changing MasterKey. Writes the new KeyGen to *new_gen. */
int  qn_conf_server_rotate_peer(const char *path, const uint8_t client_id[QN_CLIENT_ID_LEN],
                                uint32_t *new_gen);

#endif /* QN_CONF_H */
