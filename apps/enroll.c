/* SPDX-License-Identifier: Apache-2.0
 *
 * enroll.c — Client enrolment.
 *
 *   rempart2-enroll id [--tpm|--host]
 *       print the ClientID of this machine (send it to the administrator)
 *         --tpm  : from the TPM endorsement key, never changes  (default if the TPM is usable)
 *         --host : from /etc/machine-id, changes on reinstall   (default otherwise)
 *   rempart2-enroll import <client.conf> <server:port>  < psk
 *       read the PSK (64 hex) on stdin and write client.conf (created, mode 0600):
 *         [Interface] PresharedKey = <psk>   [Peer] Endpoint = <server:port>
 *
 * client.conf holds no ClientID: the sender computes it at every start-up.
 */
#include "config/qn_conf.h"
#include "core/qn_hostkey.h"
#include "crypto/qn_crypto.h"
#include "util/qn_util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int usage(void)
{
	fprintf(stderr,
	        "usage: rempart2-enroll id [--tpm|--host]\n"
	        "       rempart2-enroll import <client.conf> <server:port>  < psk\n");
	return 1;
}

static int cmd_id(enum qn_id_source src)
{
	uint8_t id[QN_CLIENT_ID_LEN];
	char hex[2 * QN_CLIENT_ID_LEN + 1];
	const char *used;

	if (qn_client_id(id, src, &used) != 0)
		return 1;
	qn_hex_encode(hex, id, sizeof(id));
	printf("%s\n", hex);
	fprintf(stderr, "(ClientID from the %s)\n", used);
	return 0;
}

static int read_psk_stdin(uint8_t psk[QN_PSK_LEN])
{
	char buf[2 * QN_PSK_LEN + 4];
	size_t got = 0;
	int rc = -1;

	for (;;) {
		ssize_t r = read(0, buf + got, sizeof(buf) - 1 - got);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			break;
		got += (size_t)r;
		if (got == sizeof(buf) - 1)
			break;
	}
	buf[got] = '\0';
	if (got >= 2 * QN_PSK_LEN && qn_hex_decode(psk, QN_PSK_LEN, buf) == 0)
		rc = 0;
	else
		qn_err("stdin: expected the PSK (%u hex characters)", 2 * QN_PSK_LEN);
	qn_memzero(buf, sizeof(buf));
	return rc;
}

static int cmd_import(const char *path, const char *endpoint)
{
	uint8_t psk[QN_PSK_LEN];
	char hex[2 * QN_PSK_LEN + 1];
	char text[2 * QN_PSK_LEN + QN_CONF_STR_MAX + 64];
	int rc = 1, fd = -1, n = 0;

	if (strchr(endpoint, ':') == NULL || strpbrk(endpoint, " #=\n") ||
	    strlen(endpoint) >= QN_CONF_STR_MAX) {
		qn_err("invalid endpoint %s (expected host:port)", endpoint);
		return 1;
	}
	if (read_psk_stdin(psk) != 0)
		goto out;
	qn_hex_encode(hex, psk, sizeof(psk));
	n = snprintf(text, sizeof(text),
	             "[Interface]\nPresharedKey = %s\n\n[Peer]\nEndpoint = %s\n", hex, endpoint);
	if (n <= 0 || (size_t)n >= sizeof(text))
		goto out;

	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0) {
		qn_err("cannot create %s: %s", path, strerror(errno));
		goto out;
	}
	if (write(fd, text, (size_t)n) != n || fsync(fd) != 0) {
		qn_err("cannot write %s", path);
		close(fd);
		unlink(path);
		fd = -1;
		goto out;
	}
	fprintf(stderr, "%s written (PresharedKey, Endpoint %s)\n", path, endpoint);
	rc = 0;
out:
	if (fd >= 0)
		close(fd);
	qn_memzero(psk, sizeof(psk));
	qn_memzero(hex, sizeof(hex));
	qn_memzero(text, sizeof(text));
	return rc;
}

int main(int argc, char **argv)
{
	if (qn_crypto_init() != 0)
		return 1;
	if (argc == 2 && strcmp(argv[1], "id") == 0)
		return cmd_id(QN_ID_AUTO);
	if (argc == 3 && strcmp(argv[1], "id") == 0 && strcmp(argv[2], "--tpm") == 0)
		return cmd_id(QN_ID_TPM);
	if (argc == 3 && strcmp(argv[1], "id") == 0 && strcmp(argv[2], "--host") == 0)
		return cmd_id(QN_ID_HOST);
	if (argc == 4 && strcmp(argv[1], "import") == 0)
		return cmd_import(argv[2], argv[3]);
	return usage();
}
