/* SPDX-License-Identifier: Apache-2.0 */
#include "config/qn_conf.h"
#include "crypto/qn_crypto.h"
#include "util/qn_util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define LINE_MAX_LEN 512

enum section { SEC_NONE, SEC_INTERFACE, SEC_PEER };

/* Opens path for reading after checking: regular file, not a symlink, mode & 077 == 0. */
static FILE *open_private(const char *path)
{
	struct stat st;
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) {
		qn_err("cannot open %s: %s", path, strerror(errno));
		return NULL;
	}
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		qn_err("%s: not a regular file", path);
		close(fd);
		return NULL;
	}
	if (st.st_mode & 077) {
		qn_err("%s: permissions too open (%03o), run: chmod 600 %s",
		       path, (unsigned)(st.st_mode & 0777), path);
		close(fd);
		return NULL;
	}
	FILE *f = fdopen(fd, "r");
	if (!f)
		close(fd);
	return f;
}

static char *trim(char *s)
{
	while (isspace((unsigned char)*s))
		s++;
	char *e = s + strlen(s);
	while (e > s && isspace((unsigned char)e[-1]))
		*--e = '\0';
	return s;
}

/* Splits "key = value" (comment already removed). Returns 0 on success. */
static int split_kv(char *line, char **key, char **val)
{
	char *eq = strchr(line, '=');
	if (!eq)
		return -1;
	*eq = '\0';
	*key = trim(line);
	*val = trim(eq + 1);
	return (**key && **val) ? 0 : -1;
}

static int parse_hex_exact(uint8_t *out, size_t len, const char *val)
{
	return strlen(val) == 2 * len ? qn_hex_decode(out, len, val) : -1;
}

static int parse_bool(bool *out, const char *val)
{
	if (strcasecmp(val, "true") == 0 || strcmp(val, "1") == 0)
		*out = true;
	else if (strcasecmp(val, "false") == 0 || strcmp(val, "0") == 0)
		*out = false;
	else
		return -1;
	return 0;
}

static int parse_u32_pos(uint32_t *out, const char *val)
{
	char *end;
	if (!val[0] || val[0] == '-')
		return -1;
	errno = 0;
	unsigned long v = strtoul(val, &end, 10);
	if (errno || *end || v == 0 || v > UINT32_MAX)
		return -1;
	*out = (uint32_t)v;
	return 0;
}

static int copy_str(char *dst, size_t cap, const char *val)
{
	size_t n = strlen(val);
	if (n == 0 || n >= cap)
		return -1;
	memcpy(dst, val, n + 1);
	return 0;
}

/* Reads one logical line; returns 1 on line, 0 on EOF, -1 on overlong line. */
static int read_line(FILE *f, char *buf, size_t cap)
{
	if (!fgets(buf, (int)cap, f))
		return 0;
	size_t n = strlen(buf);
	if (n == cap - 1 && buf[n - 1] != '\n' && !feof(f))
		return -1;
	char *hash = strchr(buf, '#');
	if (hash)
		*hash = '\0';
	return 1;
}

/* Section header "[Name]"; returns SEC_* or -1 if not a header, -2 if unknown. */
static int parse_section(const char *s)
{
	if (s[0] != '[')
		return -1;
	if (strcasecmp(s, "[Interface]") == 0)
		return SEC_INTERFACE;
	if (strcasecmp(s, "[Peer]") == 0)
		return SEC_PEER;
	return -2;
}

/* ═══════════════════════════════ server ═══════════════════════════════ */

static int server_load(const char *path, struct qn_conf_server *c, bool need_peer)
{
	char *buf = malloc(LINE_MAX_LEN);
	FILE *f = NULL;
	enum section sec = SEC_NONE;
	bool seen_iface = false, has_port = false, has_master = false, peer_has_id = true;
	unsigned lineno = 0;
	int rc = -1, r;

	memset(c, 0, sizeof(*c));
	if (!buf || !(f = open_private(path)))
		goto out;

	while ((r = read_line(f, buf, LINE_MAX_LEN)) != 0) {
		lineno++;
		if (r < 0) {
			qn_err("%s:%u: line too long", path, lineno);
			goto out;
		}
		char *s = trim(buf), *key, *val;
		if (*s == '\0')
			continue;
		int ns = parse_section(s);
		if (ns == -2) {
			qn_err("%s:%u: unknown section %s", path, lineno, s);
			goto out;
		}
		if (ns >= 0) {
			if (sec == SEC_PEER && !peer_has_id) {
				qn_err("%s:%u: previous [Peer] has no ClientID", path, lineno);
				goto out;
			}
			if (ns == SEC_INTERFACE) {
				if (seen_iface) {
					qn_err("%s:%u: duplicate [Interface]", path, lineno);
					goto out;
				}
				seen_iface = true;
			} else {
				if (c->npeers == QN_MAX_PEERS) {
					qn_err("%s:%u: at most %u peers", path, lineno, QN_MAX_PEERS);
					goto out;
				}
				c->peers[c->npeers].key_gen = 1;
				c->npeers++;
				peer_has_id = false;
			}
			sec = (enum section)ns;
			continue;
		}
		if (sec == SEC_NONE || split_kv(s, &key, &val) != 0) {
			qn_err("%s:%u: expected [Section] or Key = Value", path, lineno);
			goto out;
		}

		if (sec == SEC_INTERFACE && strcasecmp(key, "ListenPort") == 0) {
			char *end;
			long p = strtol(val, &end, 10);
			if (*end || p <= 0 || p > 65535)
				goto bad;
			c->listen_port = (uint16_t)p;
			has_port = true;
		} else if (sec == SEC_INTERFACE && strcasecmp(key, "MasterKey") == 0) {
			if (parse_hex_exact(c->master, QN_MASTER_LEN, val) != 0)
				goto bad;
			has_master = true;
		} else if (sec == SEC_INTERFACE && strcasecmp(key, "ServerID") == 0) {
			if (parse_hex_exact(c->server_id, QN_SERVER_ID_LEN, val) != 0)
				goto bad;
			c->has_server_id = true;
		} else if (sec == SEC_INTERFACE && strcasecmp(key, "StateFile") == 0) {
			qn_err("%s:%u: StateFile no longer accepted (replay state kept in memory, "
			       "30 s timestamp window)", path, lineno);
			goto out;
		} else if (sec == SEC_INTERFACE && strcasecmp(key, "UnderLoad") == 0) {
			if (parse_bool(&c->under_load, val) != 0)
				goto bad;
		} else if (sec == SEC_PEER && strcasecmp(key, "ClientID") == 0) {
			size_t i = c->npeers - 1;
			if (peer_has_id || parse_hex_exact(c->peers[i].client_id, QN_CLIENT_ID_LEN, val) != 0)
				goto bad;
			for (size_t j = 0; j < i; j++)
				if (memcmp(c->peers[j].client_id, c->peers[i].client_id, QN_CLIENT_ID_LEN) == 0) {
					qn_err("%s:%u: duplicate ClientID", path, lineno);
					goto out;
				}
			peer_has_id = true;
		} else if (sec == SEC_PEER && strcasecmp(key, "KeyGen") == 0) {
			if (parse_u32_pos(&c->peers[c->npeers - 1].key_gen, val) != 0)
				goto bad;
		} else if (sec == SEC_PEER && strcasecmp(key, "Name") == 0) {
			if (copy_str(c->peers[c->npeers - 1].name, sizeof(c->peers[0].name), val) != 0)
				goto bad;
		} else {
			qn_err("%s:%u: unknown key %s", path, lineno, key);
			goto out;
		}
		continue;
bad:
		qn_err("%s:%u: invalid value for %s", path, lineno, key);
		goto out;
	}

	if (!peer_has_id)
		qn_err("%s: last [Peer] has no ClientID", path);
	else if (!seen_iface || !has_port || !has_master)
		qn_err("%s: [Interface] needs ListenPort and MasterKey", path);
	else if (need_peer && c->npeers == 0)
		qn_err("%s: no [Peer]", path);
	else
		rc = 0;
out:
	if (buf) {
		qn_memzero(buf, LINE_MAX_LEN);
		free(buf);
	}
	if (f)
		fclose(f);
	if (rc != 0)
		qn_conf_server_clear(c);
	return rc;
}

int qn_conf_server_load(const char *path, struct qn_conf_server *c)
{
	return server_load(path, c, true);
}

int qn_conf_server_load_for_enrol(const char *path, struct qn_conf_server *c)
{
	return server_load(path, c, false);
}

/* ═══════════════════════════════ client ═══════════════════════════════ */

static int parse_endpoint(struct qn_conf_client *c, const char *val)
{
	const char *colon = strrchr(val, ':');
	const char *h = val;
	size_t hl;

	if (!colon || colon == val)
		return -1;
	hl = (size_t)(colon - val);
	if (val[0] == '[') {                         /* [IPv6]:port */
		if (colon[-1] != ']')
			return -1;
		h = val + 1;
		hl -= 2;
	}
	if (hl == 0 || hl >= sizeof(c->host) || strlen(colon + 1) >= sizeof(c->port))
		return -1;
	char *end;
	long p = strtol(colon + 1, &end, 10);
	if (*end || p <= 0 || p > 65535)
		return -1;
	memcpy(c->host, h, hl);
	c->host[hl] = '\0';
	strcpy(c->port, colon + 1);
	return 0;
}

int qn_conf_client_load(const char *path, struct qn_conf_client *c)
{
	char *buf = malloc(LINE_MAX_LEN);
	FILE *f = NULL;
	enum section sec = SEC_NONE;
	bool seen_iface = false, seen_peer = false, has_ep = false;
	unsigned lineno = 0;
	int rc = -1, r;

	memset(c, 0, sizeof(*c));
	c->key_gen = 1;
	if (!buf || !(f = open_private(path)))
		goto out;

	while ((r = read_line(f, buf, LINE_MAX_LEN)) != 0) {
		lineno++;
		if (r < 0) {
			qn_err("%s:%u: line too long", path, lineno);
			goto out;
		}
		char *s = trim(buf), *key, *val;
		if (*s == '\0')
			continue;
		int ns = parse_section(s);
		if (ns == -2) {
			qn_err("%s:%u: unknown section %s", path, lineno, s);
			goto out;
		}
		if (ns >= 0) {
			bool *seen = ns == SEC_INTERFACE ? &seen_iface : &seen_peer;
			if (*seen) {
				qn_err("%s:%u: section %s given twice (one server per file)", path, lineno, s);
				goto out;
			}
			*seen = true;
			sec = (enum section)ns;
			continue;
		}
		if (sec == SEC_NONE || split_kv(s, &key, &val) != 0) {
			qn_err("%s:%u: expected [Section] or Key = Value", path, lineno);
			goto out;
		}

		if (sec == SEC_INTERFACE && (strcasecmp(key, "ClientID") == 0 ||
		                             strcasecmp(key, "HostKey") == 0 ||
		                             strcasecmp(key, "TPMKey") == 0)) {
			qn_err("%s:%u: %s no longer accepted (the ClientID is computed at start-up; "
			       "keep only PresharedKey or MasterKey)", path, lineno, key);
			goto out;
		} else if (sec == SEC_INTERFACE && strcasecmp(key, "MasterKey") == 0) {
			if (parse_hex_exact(c->master, QN_MASTER_LEN, val) != 0)
				goto bad;
			c->has_master = true;
		} else if (sec == SEC_INTERFACE && strcasecmp(key, "PresharedKey") == 0) {
			if (parse_hex_exact(c->psk, QN_PSK_LEN, val) != 0)
				goto bad;
			c->has_psk = true;
		} else if (sec == SEC_INTERFACE && strcasecmp(key, "ServerID") == 0) {
			if (parse_hex_exact(c->server_id, QN_SERVER_ID_LEN, val) != 0)
				goto bad;
		} else if (sec == SEC_INTERFACE && strcasecmp(key, "KeyGen") == 0) {
			if (parse_u32_pos(&c->key_gen, val) != 0)
				goto bad;
		} else if (sec == SEC_PEER && strcasecmp(key, "Endpoint") == 0) {
			if (parse_endpoint(c, val) != 0)
				goto bad;
			has_ep = true;
		} else {
			qn_err("%s:%u: unknown key %s", path, lineno, key);
			goto out;
		}
		continue;
bad:
		qn_err("%s:%u: invalid value for %s", path, lineno, key);
		goto out;
	}

	if (!has_ep)
		qn_err("%s: [Peer] needs Endpoint", path);
	else if (c->has_psk + c->has_master != 1)
		qn_err("%s: [Interface] needs exactly one of PresharedKey or MasterKey", path);
	else
		rc = 0;
out:
	if (buf) {
		qn_memzero(buf, LINE_MAX_LEN);
		free(buf);
	}
	if (f)
		fclose(f);
	if (rc != 0)
		qn_conf_client_clear(c);
	return rc;
}

void qn_conf_server_clear(struct qn_conf_server *c)
{
	qn_memzero(c, sizeof(*c));
}

void qn_conf_client_clear(struct qn_conf_client *c)
{
	qn_memzero(c, sizeof(*c));
}

/* ═══════════════════════════ derivation, enrolment ═══════════════════════════ */

int qn_psk_for_client(uint8_t psk[QN_PSK_LEN], const uint8_t master[QN_MASTER_LEN],
                      const uint8_t server_id[QN_SERVER_ID_LEN],
                      const uint8_t client_id[QN_CLIENT_ID_LEN], uint32_t key_gen)
{
	static const char salt[] = "rp2 master";
	uint8_t prk[QN_HASH_LEN];
	uint8_t ctx[QN_SERVER_ID_LEN + QN_CLIENT_ID_LEN + 4];

	if (key_gen == 0)
		return -1;
	if (server_id)
		memcpy(ctx, server_id, QN_SERVER_ID_LEN);
	else
		memset(ctx, 0, QN_SERVER_ID_LEN);
	memcpy(ctx + QN_SERVER_ID_LEN, client_id, QN_CLIENT_ID_LEN);
	qn_put_le32(ctx + QN_SERVER_ID_LEN + QN_CLIENT_ID_LEN, key_gen);

	qn_hkdf_extract(prk, (const uint8_t *)salt, sizeof(salt) - 1, master, QN_MASTER_LEN);
	int rc = qn_expand_label(psk, QN_PSK_LEN, prk, QN_HASH_LEN, "client psk",
	                         ctx, sizeof(ctx));
	qn_memzero(prk, sizeof(prk));
	qn_memzero(ctx, sizeof(ctx));
	if (rc)
		qn_memzero(psk, QN_PSK_LEN);
	return rc ? -1 : 0;
}

int qn_conf_server_add_peer(const char *path, const uint8_t client_id[QN_CLIENT_ID_LEN],
                            const char *name)
{
	struct qn_conf_server *c = malloc(sizeof(*c));
	char hex[2 * QN_CLIENT_ID_LEN + 1];
	char line[180];
	int rc = -1;

	if (!c)
		return -1;
	if (qn_conf_server_load_for_enrol(path, c) != 0)
		goto out;
	for (size_t i = 0; i < c->npeers; i++)
		if (memcmp(c->peers[i].client_id, client_id, QN_CLIENT_ID_LEN) == 0) {
			qn_err("%s: ClientID already present", path);
			goto out;
		}
	if (c->npeers == QN_MAX_PEERS) {
		qn_err("%s: at most %u peers", path, QN_MAX_PEERS);
		goto out;
	}
	if (name && (strlen(name) >= sizeof(c->peers[0].name) || strpbrk(name, "#=[]\n\r"))) {
		qn_err("invalid peer name");
		goto out;
	}

	qn_hex_encode(hex, client_id, QN_CLIENT_ID_LEN);
	int n = name ? snprintf(line, sizeof(line), "\n[Peer]\nName = %s\nClientID = %s\nKeyGen = 1\n", name, hex)
	             : snprintf(line, sizeof(line), "\n[Peer]\nClientID = %s\nKeyGen = 1\n", hex);
	int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) {
		qn_err("cannot open %s: %s", path, strerror(errno));
		goto out;
	}
	if (n > 0 && (size_t)n < sizeof(line) && write(fd, line, (size_t)n) == n && fsync(fd) == 0)
		rc = 0;
	close(fd);
out:
	qn_conf_server_clear(c);
	free(c);
	return rc;
}

int qn_conf_server_rotate_peer(const char *path, const uint8_t client_id[QN_CLIENT_ID_LEN],
                               uint32_t *new_gen)
{
	struct qn_conf_server *c = malloc(sizeof(*c));
	char tmp_path[QN_CONF_STR_MAX + 16];
	char mhex[2 * QN_MASTER_LEN + 1], shex[2 * QN_SERVER_ID_LEN + 1], chex[2 * QN_CLIENT_ID_LEN + 1];
	int fd = -1, rc = -1;
	FILE *f = NULL;

	if (!c)
		return -1;
	if (qn_conf_server_load(path, c) != 0)
		goto out;

	size_t found = c->npeers;
	for (size_t i = 0; i < c->npeers; i++)
		if (memcmp(c->peers[i].client_id, client_id, QN_CLIENT_ID_LEN) == 0) {
			found = i;
			break;
		}
	if (found == c->npeers) {
		qn_err("%s: ClientID not found", path);
		goto out;
	}
	if (c->peers[found].key_gen == UINT32_MAX) {
		qn_err("%s: KeyGen overflow", path);
		goto out;
	}
	c->peers[found].key_gen++;

	if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", path, (long)getpid()) >= (int)sizeof(tmp_path))
		goto out;
	fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0) {
		qn_err("cannot create %s: %s", tmp_path, strerror(errno));
		goto out;
	}
	f = fdopen(fd, "w");
	if (!f) {
		close(fd);
		unlink(tmp_path);
		goto out;
	}

	qn_hex_encode(mhex, c->master, QN_MASTER_LEN);
	fprintf(f, "[Interface]\nListenPort = %u\nMasterKey = %s\n", c->listen_port, mhex);
	if (c->has_server_id) {
		qn_hex_encode(shex, c->server_id, QN_SERVER_ID_LEN);
		fprintf(f, "ServerID = %s\n", shex);
	}
	if (c->under_load)
		fprintf(f, "UnderLoad = true\n");
	for (size_t i = 0; i < c->npeers; i++) {
		qn_hex_encode(chex, c->peers[i].client_id, QN_CLIENT_ID_LEN);
		fprintf(f, "\n[Peer]\n");
		if (c->peers[i].name[0])
			fprintf(f, "Name = %s\n", c->peers[i].name);
		fprintf(f, "ClientID = %s\nKeyGen = %u\n", chex, c->peers[i].key_gen);
	}
	if (fflush(f) == 0 && fsync(fileno(f)) == 0 && fclose(f) == 0) {
		f = NULL;
		if (rename(tmp_path, path) == 0) {
			if (new_gen)
				*new_gen = c->peers[found].key_gen;
			rc = 0;
		} else {
			qn_err("cannot rename %s -> %s: %s", tmp_path, path, strerror(errno));
			unlink(tmp_path);
		}
	} else {
		fclose(f);
		f = NULL;
		unlink(tmp_path);
	}
out:
	qn_memzero(mhex, sizeof(mhex));
	qn_conf_server_clear(c);
	free(c);
	return rc;
}
