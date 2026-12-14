/* SPDX-License-Identifier: Apache-2.0 */
#include "core/qn_hostkey.h"
#include "core/qn_tpm.h"
#include "crypto/qn_crypto.h"
#include "util/qn_util.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int qn_host_client_id(uint8_t id[QN_CLIENT_ID_LEN])
{
	static const char label[] = "rp2 host id";
	uint8_t buf[sizeof(label) - 1 + 32], h[QN_HASH_LEN];
	char mid[64];
	int fd = open("/etc/machine-id", O_RDONLY | O_CLOEXEC);
	ssize_t n = fd >= 0 ? read(fd, mid, sizeof(mid) - 1) : -1;

	if (fd >= 0)
		close(fd);
	if (n < 32) {
		qn_err("/etc/machine-id unreadable");
		return -1;
	}
	for (int i = 0; i < 32; i++)
		if (!isxdigit((unsigned char)mid[i])) {
			qn_err("/etc/machine-id malformed");
			return -1;
		}
	memcpy(buf, label, sizeof(label) - 1);
	memcpy(buf + sizeof(label) - 1, mid, 32);
	qn_hash(h, buf, sizeof(buf));
	memcpy(id, h, QN_CLIENT_ID_LEN);
	return 0;
}

int qn_client_id(uint8_t id[QN_CLIENT_ID_LEN], enum qn_id_source src, const char **used)
{
	if (src != QN_ID_HOST) {
		if (qn_tpm_client_id(id, src == QN_ID_AUTO) == 0) {
			*used = "TPM endorsement key";
			return 0;
		}
		if (src == QN_ID_TPM)
			return -1;
		fprintf(stderr, "TPM not usable (no TPM, or not root / group tss): "
		                "ClientID from /etc/machine-id\n");
	}
	*used = "/etc/machine-id";
	return qn_host_client_id(id);
}
