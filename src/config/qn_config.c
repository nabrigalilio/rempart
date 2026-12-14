/* SPDX-License-Identifier: Apache-2.0 */
#include "config/qn_config.h"
#include "util/qn_util.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int qn_psk_load(const char *path, uint8_t psk[QN_PSK_LEN])
{
	char buf[2 * QN_PSK_LEN + 8];
	struct stat st;
	ssize_t n;
	int rc = -1;

	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) {
		qn_err("cannot open PSK file %s: %s", path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		qn_err("%s: not a regular file", path);
		goto out;
	}
	if (st.st_mode & 077) {
		qn_err("%s: permissions too open (%03o), run: chmod 600 %s",
		       path, (unsigned)(st.st_mode & 0777), path);
		goto out;
	}

	n = read(fd, buf, sizeof(buf) - 1);
	if (n < (ssize_t)(2 * QN_PSK_LEN)) {
		qn_err("%s: expected %u hex characters", path, 2 * QN_PSK_LEN);
		goto out;
	}
	buf[n] = '\0';
	if (qn_hex_decode(psk, QN_PSK_LEN, buf) != 0) {
		qn_err("%s: invalid hex", path);
		goto out;
	}
	rc = 0;
out:
	qn_memzero(buf, sizeof(buf));
	close(fd);
	return rc;
}

int qn_psk_generate(const char *path)
{
	uint8_t psk[QN_PSK_LEN];
	char hex[2 * QN_PSK_LEN + 2];
	int rc = -1;

	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0) {
		qn_err("cannot create %s: %s", path, strerror(errno));
		return -1;
	}
	qn_random(psk, sizeof(psk));
	qn_hex_encode(hex, psk, sizeof(psk));
	hex[2 * QN_PSK_LEN] = '\n';
	hex[2 * QN_PSK_LEN + 1] = '\0';
	if (write(fd, hex, 2 * QN_PSK_LEN + 1) == (ssize_t)(2 * QN_PSK_LEN + 1) &&
	    fsync(fd) == 0)
		rc = 0;
	qn_memzero(psk, sizeof(psk));
	qn_memzero(hex, sizeof(hex));
	close(fd);
	if (rc != 0)
		unlink(path);
	return rc;
}
