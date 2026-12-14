/* SPDX-License-Identifier: Apache-2.0 */
#include "core/qn_tpm.h"

#include "crypto/qn_crypto.h"
#include "util/qn_util.h"

#include <string.h>

#ifndef QN_HAVE_TPM

int qn_tpm_client_id(uint8_t id[QN_CLIENT_ID_LEN], int quiet)
{
	(void)id;
	if (!quiet)
		qn_err("built without TPM support (tpm2-tss)");
	return -1;
}

#else

#include <stdlib.h>
#include <time.h>

#include <tss2/tss2_esys.h>
#include <tss2/tss2_rc.h>
#include <tss2/tss2_tctildr.h>

#define TPM_DEVICE  "device:/dev/tpmrm0"
#define TPM_RETRIES 20
#define ID_LABEL    "rp2 tpm id"

/* TCG EK Credential Profile 2.0, template L-2: policy = PolicySecret(TPM_RH_ENDORSEMENT) */
static const uint8_t EK_POLICY[32] = {
	0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
	0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
};

static int is_transient(TSS2_RC rc)
{
	TSS2_RC c = rc & 0xFFFF;
	if ((rc & TSS2_RC_LAYER_MASK) != TSS2_TPM_RC_LAYER &&
	    (rc & TSS2_RC_LAYER_MASK) != TSS2_RESMGR_TPM_RC_LAYER)
		return rc == TSS2_ESYS_RC_TRY_AGAIN;
	return c == TPM2_RC_RETRY || c == TPM2_RC_YIELDED || c == TPM2_RC_TESTING ||
	       c == TPM2_RC_OBJECT_MEMORY;
}

int qn_tpm_client_id(uint8_t id[QN_CLIENT_ID_LEN], int quiet)
{
	TSS2_TCTI_CONTEXT *tcti = NULL;
	ESYS_CONTEXT *esys = NULL;
	ESYS_TR ek = ESYS_TR_NONE;
	TPM2B_PUBLIC *pub = NULL;
	TPM2B_CREATION_DATA *cdata = NULL;
	TPM2B_DIGEST *chash = NULL;
	TPMT_TK_CREATION *ticket = NULL;
	TSS2_RC rc;
	int ret = -1;

	TPM2B_SENSITIVE_CREATE in_sens = { 0 };
	TPM2B_DATA outside = { 0 };
	TPML_PCR_SELECTION pcrs = { 0 };
	TPM2B_PUBLIC tmpl = {
		.publicArea = {
			.type = TPM2_ALG_ECC,
			.nameAlg = TPM2_ALG_SHA256,
			.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
			                    TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_ADMINWITHPOLICY |
			                    TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT,
			.authPolicy = { .size = sizeof(EK_POLICY) },
			.parameters.eccDetail = {
				.symmetric = { .algorithm = TPM2_ALG_AES, .keyBits.aes = 128,
				               .mode.aes = TPM2_ALG_CFB },
				.scheme = { .scheme = TPM2_ALG_NULL },
				.curveID = TPM2_ECC_NIST_P256,
				.kdf = { .scheme = TPM2_ALG_NULL },
			},
			.unique.ecc = { .x = { .size = 32 }, .y = { .size = 32 } },
		},
	};
	memcpy(tmpl.publicArea.authPolicy.buffer, EK_POLICY, sizeof(EK_POLICY));

	setenv("TSS2_LOG", "all+NONE", 0);    /* tpm2-tss logs to stderr; errors go through qn_err */

	rc = Tss2_TctiLdr_Initialize(TPM_DEVICE, &tcti);
	if (rc != TSS2_RC_SUCCESS) {
		if (!quiet)
			qn_err("TPM: cannot open /dev/tpmrm0 (no TPM, or not root / group tss)");
		return -1;
	}
	rc = Esys_Initialize(&esys, tcti, NULL);
	if (rc != TSS2_RC_SUCCESS) {
		if (!quiet)
			qn_err("TPM: %s", Tss2_RC_Decode(rc));
		goto out;
	}

	for (int n = 0;; n++) {
		rc = Esys_CreatePrimary(esys, ESYS_TR_RH_ENDORSEMENT, ESYS_TR_PASSWORD,
		                        ESYS_TR_NONE, ESYS_TR_NONE, &in_sens, &tmpl, &outside,
		                        &pcrs, &ek, &pub, &cdata, &chash, &ticket);
		if (!is_transient(rc) || n >= TPM_RETRIES)
			break;
		nanosleep(&(struct timespec){ 0, 50 * 1000000L }, NULL);
	}
	if (rc != TSS2_RC_SUCCESS) {
		if (!quiet)
			qn_err("TPM: cannot create the EK: %s", Tss2_RC_Decode(rc));
		goto out;
	}

	const TPMS_ECC_POINT *q = &pub->publicArea.unique.ecc;
	const size_t ll = sizeof(ID_LABEL) - 1;
	uint8_t msg[sizeof(ID_LABEL) - 1 + 2 * TPM2_MAX_ECC_KEY_BYTES];
	uint8_t h[QN_HASH_LEN];
	if (q->x.size != 32 || q->y.size != 32) {
		if (!quiet)
			qn_err("TPM: unexpected EK size");
		goto out;
	}
	memcpy(msg, ID_LABEL, ll);
	memcpy(msg + ll, q->x.buffer, 32);
	memcpy(msg + ll + 32, q->y.buffer, 32);
	qn_hash(h, msg, ll + 64);
	memcpy(id, h, QN_CLIENT_ID_LEN);
	ret = 0;
out:
	if (ek != ESYS_TR_NONE)
		Esys_FlushContext(esys, ek);
	Esys_Free(pub); Esys_Free(cdata); Esys_Free(chash); Esys_Free(ticket);
	if (esys)
		Esys_Finalize(&esys);
	Tss2_TctiLdr_Finalize(&tcti);
	return ret;
}

#endif /* QN_HAVE_TPM */
