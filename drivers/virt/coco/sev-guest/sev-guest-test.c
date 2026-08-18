// SPDX-License-Identifier: GPL-2.0-only

#include <kunit/device.h>
#include <kunit/test.h>

enum snp_guest_test_fault {
	SNP_GUEST_TEST_NO_FAULT,
	SNP_GUEST_TEST_BAD_TYPE,
	SNP_GUEST_TEST_BAD_VERSION,
	SNP_GUEST_TEST_BAD_SEQUENCE,
	SNP_GUEST_TEST_SHORT_RESPONSE,
	SNP_GUEST_TEST_LONG_RESPONSE,
	SNP_GUEST_TEST_BAD_AUTHTAG,
	SNP_GUEST_TEST_BAD_RESERVED,
};

struct snp_guest_test_firmware {
	enum snp_guest_test_fault fault;
	u64 exitinfo2;
	u32 status;
	int transport_ret;
	unsigned int calls;
	u64 seqno;
	u16 req_size;
	u8 req_type;
	u8 resp_type;
	u8 version;
	u8 request[SNP_VERIFY_REPORT_SIZE];
};

struct snp_guest_test_ctx {
	struct snp_guest_dev snp_dev;
	struct snp_guest_test_firmware firmware;
	u32 seqno;
	u8 key[VMPCK_KEY_LEN];
	unsigned int wiped_calls;
	bool request_wiped;
};

union snp_guest_test_req {
	struct snp_verify_report_req verify_report;
	struct snp_set_migration_info_req set_migration_info;
	struct snp_set_handoff_secret_req set_handoff_secret;
	struct snp_rebind_req rebind;
};

static int snp_guest_test_crypt(struct snp_guest_dev *snp_dev, struct snp_guest_msg *msg,
				void *src, void *dst, size_t len, bool encrypt)
{
	struct snp_guest_crypto *crypto = snp_dev->crypto;

	memset(crypto->iv, 0, crypto->iv_len);
	memcpy(crypto->iv, &msg->hdr.msg_seqno, sizeof(msg->hdr.msg_seqno));

	return enc_dec_message(crypto, msg, src, dst, len, encrypt);
}

static int snp_guest_test_issue_request(struct snp_guest_dev *snp_dev, u64 exit_code,
					struct snp_guest_request_ioctl *rio)
{
	struct snp_guest_test_firmware *firmware = snp_dev->transport_data;
	struct snp_guest_msg *request = snp_dev->request;
	struct snp_guest_msg *response = snp_dev->response;
	const struct snp_guest_msg_desc *desc;
	struct snp_guest_msg_hdr *hdr;
	union {
		struct snp_guest_msg_resp response;
		u8 bytes[sizeof(struct snp_guest_msg_resp) + 1];
	} payload = {};
	u16 response_size;
	int ret;

	firmware->calls++;
	rio->exitinfo2 = firmware->exitinfo2;
	if (firmware->transport_ret)
		return firmware->transport_ret;

	if (exit_code != SVM_VMGEXIT_GUEST_REQUEST)
		return -EINVAL;

	hdr = &request->hdr;
	desc = find_snp_guest_msg_desc(hdr->msg_type, hdr->msg_version);
	if (!desc || hdr->msg_sz > sizeof(firmware->request))
		return -EINVAL;

	memset(firmware->request, 0, sizeof(firmware->request));
	ret = snp_guest_test_crypt(snp_dev, request, request->payload, firmware->request,
				   hdr->msg_sz + snp_dev->crypto->a_len, false);
	if (ret)
		return ret;

	firmware->seqno = hdr->msg_seqno;
	firmware->req_size = hdr->msg_sz;
	firmware->req_type = hdr->msg_type;
	firmware->version = hdr->msg_version;

	payload.response.status = firmware->status;
	if (firmware->fault == SNP_GUEST_TEST_BAD_RESERVED)
		payload.response.rsvd[0] = 1;

	response_size = desc->resp_size;
	if (firmware->fault == SNP_GUEST_TEST_SHORT_RESPONSE)
		response_size--;
	else if (firmware->fault == SNP_GUEST_TEST_LONG_RESPONSE)
		response_size++;

	memset(response, 0, sizeof(*response));
	hdr = &response->hdr;
	hdr->algo = SNP_AEAD_AES_256_GCM;
	hdr->hdr_version = MSG_HDR_VER;
	hdr->hdr_sz = sizeof(*hdr);
	hdr->msg_type = desc->resp_type;
	hdr->msg_version = desc->version;
	hdr->msg_seqno = request->hdr.msg_seqno + 1;
	hdr->msg_vmpck = snp_dev->vmpck_id;
	hdr->msg_sz = response_size;

	if (firmware->fault == SNP_GUEST_TEST_BAD_TYPE)
		hdr->msg_type += 2;
	else if (firmware->fault == SNP_GUEST_TEST_BAD_VERSION)
		hdr->msg_version++;
	else if (firmware->fault == SNP_GUEST_TEST_BAD_SEQUENCE)
		hdr->msg_seqno++;

	firmware->resp_type = hdr->msg_type;
	ret = snp_guest_test_crypt(snp_dev, response, payload.bytes, response->payload,
				   response_size, true);
	if (ret)
		return ret;

	if (firmware->fault == SNP_GUEST_TEST_BAD_AUTHTAG)
		hdr->authtag[0] ^= 1;

	return 0;
}

static const struct snp_guest_transport_ops snp_guest_test_transport = {
	.issue_guest_request = snp_guest_test_issue_request,
};

static void snp_guest_test_request_wiped(struct snp_guest_dev *snp_dev,
					 const void *req, size_t size)
{
	struct snp_guest_test_ctx *ctx;

	ctx = container_of(snp_dev, struct snp_guest_test_ctx, snp_dev);
	ctx->wiped_calls++;
	ctx->request_wiped = !memchr_inv(req, 0, size);
}

static void snp_guest_test_free_crypto(void *data)
{
	deinit_crypto(data);
}

static struct snp_guest_test_ctx *snp_guest_test_alloc_ctx(struct kunit *test)
{
	struct snp_guest_test_ctx *ctx;
	int ret;

	ctx = kunit_kzalloc(test, sizeof(*ctx), GFP_KERNEL);
	if (!ctx) {
		kunit_err(test, "failed to allocate test context\n");
		return NULL;
	}

	ctx->snp_dev.request = kunit_kzalloc(test, sizeof(struct snp_guest_msg), GFP_KERNEL);
	ctx->snp_dev.response = kunit_kzalloc(test, sizeof(struct snp_guest_msg), GFP_KERNEL);
	if (!ctx->snp_dev.request || !ctx->snp_dev.response) {
		kunit_err(test, "failed to allocate test message pages\n");
		return NULL;
	}

	memset(ctx->key, 0xa5, sizeof(ctx->key));
	ctx->snp_dev.dev = test->priv;
	ctx->snp_dev.vmpck = ctx->key;
	ctx->snp_dev.vmpck_id = 0;
	ctx->snp_dev.os_area_msg_seqno = &ctx->seqno;
	ctx->snp_dev.transport = &snp_guest_test_transport;
	ctx->snp_dev.transport_data = &ctx->firmware;
	ctx->snp_dev.test_request_wiped = snp_guest_test_request_wiped;
	ctx->snp_dev.crypto = init_crypto(&ctx->snp_dev, ctx->key, sizeof(ctx->key));
	if (!ctx->snp_dev.crypto) {
		kunit_err(test, "failed to initialize test crypto\n");
		return NULL;
	}

	ret = kunit_add_action_or_reset(test, snp_guest_test_free_crypto,
					ctx->snp_dev.crypto);
	if (ret) {
		kunit_err(test, "failed to register crypto cleanup: %d\n", ret);
		return NULL;
	}

	return ctx;
}

static void snp_guest_test_build_req(const struct snp_guest_msg_desc *desc,
				     union snp_guest_test_req *req)
{
	memset(req, desc->req_type, desc->req_size);

	switch (desc->req_type) {
	case SNP_MSG_SET_MIGRATION_INFO_REQ:
		req->set_migration_info.gctx_paddr = 0x2000;
		req->set_migration_info.control = SNP_MIGRATION_ALG_AES_GCM_256;
		break;
	case SNP_MSG_SET_HANDOFF_SECRET_REQ:
		req->set_handoff_secret.gctx_paddr = 0x3000;
		break;
	case SNP_MSG_REBIND_REQ:
		req->rebind.gctx_paddr = 0x4000 | SNP_REBIND_MIGRATION_DATA_VALID;
		break;
	}
}

static struct snp_guest_msg_ioctl
snp_guest_test_build_ioctl(const struct snp_guest_msg_desc *desc, const void *req,
			   const struct snp_guest_msg_resp *resp)
{
	struct snp_guest_msg_ioctl arg = {
		.msg_type = desc->req_type,
		.msg_version = desc->version,
		.req_len = desc->req_size,
		.resp_len = desc->resp_size,
		.req_data = (uintptr_t)req,
		.resp_data = (uintptr_t)resp,
		.exitinfo2 = 0xff,
	};

	return arg;
}

static int snp_guest_test_submit(struct snp_guest_test_ctx *ctx,
				 struct snp_guest_msg_ioctl *arg, void *req,
				 struct snp_guest_msg_resp *resp)
{
	const struct snp_guest_msg_desc *desc;
	struct snp_req_resp io = {
		.req_data = KERNEL_SOCKPTR(req),
		.resp_data = KERNEL_SOCKPTR(resp),
	};
	int ret;

	ret = validate_snp_guest_msg_ioctl(arg, &desc);
	if (ret)
		return ret;

	return snp_guest_msg_request(&ctx->snp_dev, arg, desc, &io);
}

static void snp_guest_test_layout(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, sizeof(struct snp_verify_report_req), (size_t)0x4a0);
	KUNIT_EXPECT_EQ(test, sizeof(struct snp_set_migration_info_req), (size_t)0x90);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_set_migration_info_req, report_id),
			(size_t)0x08);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_set_migration_info_req, migration_key),
			(size_t)0x28);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_set_migration_info_req, migration_data),
			(size_t)0x48);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_set_migration_info_req, control),
			(size_t)0x88);
	KUNIT_EXPECT_EQ(test, sizeof(struct snp_set_handoff_secret_req), (size_t)0x48);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_set_handoff_secret_req, report_id),
			(size_t)0x08);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_set_handoff_secret_req, handoff_secret),
			(size_t)0x28);
	KUNIT_EXPECT_EQ(test, sizeof(struct snp_rebind_req), (size_t)0xa8);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_rebind_req, report_id), (size_t)0x08);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_rebind_req, handoff_secret),
			(size_t)0x28);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_rebind_req, new_handoff_secret),
			(size_t)0x48);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_rebind_req, migration_data),
			(size_t)0x68);
	KUNIT_EXPECT_EQ(test, sizeof(struct snp_guest_msg_resp), (size_t)0x10);
	KUNIT_EXPECT_EQ(test, sizeof(struct snp_guest_msg_ioctl), (size_t)0x38);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_guest_msg_ioctl, req_data), (size_t)0x10);
	KUNIT_EXPECT_EQ(test, offsetof(struct snp_guest_msg_ioctl, exitinfo2), (size_t)0x20);
	KUNIT_EXPECT_EQ(test, _IOC_NR(SNP_GUEST_MSG), 4U);
	KUNIT_EXPECT_EQ(test, _IOC_SIZE(SNP_GUEST_MSG),
			(unsigned int)sizeof(struct snp_guest_msg_ioctl));
}

static void snp_guest_test_allowlist(struct kunit *test)
{
	static const u8 req_types[] = {
		SNP_MSG_VERIFY_REPORT_REQ,
		SNP_MSG_SET_MIGRATION_INFO_REQ,
		SNP_MSG_SET_HANDOFF_SECRET_REQ,
		SNP_MSG_REBIND_REQ,
	};
	static const u8 resp_types[] = {
		SNP_MSG_VERIFY_REPORT_RSP,
		SNP_MSG_SET_MIGRATION_INFO_RSP,
		SNP_MSG_SET_HANDOFF_SECRET_RSP,
		SNP_MSG_REBIND_RSP,
	};
	static const u8 rejected_types[] = {
		SNP_MSG_REPORT_REQ, 31, 33, 35, 37, 39, SNP_MSG_TYPE_MAX, 151,
	};
	int i;

	KUNIT_ASSERT_EQ(test, ARRAY_SIZE(snp_guest_msg_descs), ARRAY_SIZE(req_types));

	for (i = 0; i < ARRAY_SIZE(req_types); i++) {
		const struct snp_guest_msg_desc *desc;

		desc = find_snp_guest_msg_desc(req_types[i], SNP_GUEST_MSG_VERSION_1);
		KUNIT_ASSERT_NOT_NULL(test, desc);
		KUNIT_EXPECT_EQ(test, desc->resp_type, resp_types[i]);
		KUNIT_EXPECT_NULL(test, find_snp_guest_msg_desc(req_types[i], 0));
		KUNIT_EXPECT_NULL(test, find_snp_guest_msg_desc(req_types[i], 2));
	}

	for (i = 0; i < ARRAY_SIZE(rejected_types); i++)
		KUNIT_EXPECT_NULL(test,
				  find_snp_guest_msg_desc(rejected_types[i],
							  SNP_GUEST_MSG_VERSION_1));
}

static void snp_guest_test_envelope_validation(struct kunit *test)
{
	const struct snp_guest_msg_desc *desc = &snp_guest_msg_descs[0];
	const struct snp_guest_msg_desc *matched;
	struct snp_guest_msg_resp resp;
	union snp_guest_test_req req;
	struct snp_guest_msg_ioctl valid;
	struct snp_guest_msg_ioctl arg;

	valid = snp_guest_test_build_ioctl(desc, &req, &resp);
	KUNIT_EXPECT_EQ(test, validate_snp_guest_msg_ioctl(&valid, &matched), 0);
	KUNIT_EXPECT_PTR_EQ(test, matched, desc);

	arg = valid;
	arg.flags = 1;
	KUNIT_EXPECT_EQ(test, validate_snp_guest_msg_ioctl(&arg, &matched), -EINVAL);

	arg = valid;
	arg.rsvd0 = 1;
	KUNIT_EXPECT_EQ(test, validate_snp_guest_msg_ioctl(&arg, &matched), -EINVAL);

	arg = valid;
	arg.rsvd1[1] = 1;
	KUNIT_EXPECT_EQ(test, validate_snp_guest_msg_ioctl(&arg, &matched), -EINVAL);

	arg = valid;
	arg.req_len--;
	KUNIT_EXPECT_EQ(test, validate_snp_guest_msg_ioctl(&arg, &matched), -EINVAL);

	arg = valid;
	arg.resp_len++;
	KUNIT_EXPECT_EQ(test, validate_snp_guest_msg_ioctl(&arg, &matched), -EINVAL);

	arg = valid;
	arg.req_data = 0;
	KUNIT_EXPECT_EQ(test, validate_snp_guest_msg_ioctl(&arg, &matched), -EINVAL);

	arg = valid;
	arg.resp_data = 0;
	KUNIT_EXPECT_EQ(test, validate_snp_guest_msg_ioctl(&arg, &matched), -EINVAL);

	arg = valid;
	arg.msg_type = SNP_MSG_VERIFY_REPORT_RSP;
	KUNIT_EXPECT_EQ(test, validate_snp_guest_msg_ioctl(&arg, &matched), -EINVAL);
}

static void snp_guest_test_request_validation(struct kunit *test)
{
	struct snp_set_migration_info_req migration = {
		.gctx_paddr = 0x1000,
		.control = SNP_MIGRATION_ALG_AES_GCM_256,
	};
	struct snp_set_handoff_secret_req handoff = {
		.gctx_paddr = 0x2000,
	};
	struct snp_rebind_req rebind = {
		.gctx_paddr = 0x3000,
	};

	KUNIT_EXPECT_EQ(test, validate_set_migration_info(&migration), 0);
	migration.control |= SNP_MIGRATION_INFO_ROLE_MASK;
	KUNIT_EXPECT_EQ(test, validate_set_migration_info(&migration), 0);
	migration.gctx_paddr |= 1;
	KUNIT_EXPECT_EQ(test, validate_set_migration_info(&migration), -EINVAL);
	migration.gctx_paddr &= PAGE_MASK;
	migration.control = 2;
	KUNIT_EXPECT_EQ(test, validate_set_migration_info(&migration), -EINVAL);
	migration.control = SNP_MIGRATION_ALG_AES_GCM_256 | BIT_ULL(17);
	KUNIT_EXPECT_EQ(test, validate_set_migration_info(&migration), -EINVAL);

	KUNIT_EXPECT_EQ(test, validate_set_handoff_secret(&handoff), 0);
	handoff.gctx_paddr |= 1;
	KUNIT_EXPECT_EQ(test, validate_set_handoff_secret(&handoff), -EINVAL);

	KUNIT_EXPECT_EQ(test, validate_rebind(&rebind), 0);
	rebind.gctx_paddr |= SNP_REBIND_MIGRATION_DATA_VALID;
	KUNIT_EXPECT_EQ(test, validate_rebind(&rebind), 0);
	rebind.gctx_paddr |= 1;
	KUNIT_EXPECT_EQ(test, validate_rebind(&rebind), -EINVAL);
}

static void snp_guest_test_all_messages(struct kunit *test)
{
	struct snp_guest_test_ctx *ctx = snp_guest_test_alloc_ctx(test);
	union snp_guest_test_req req;
	struct snp_guest_msg_resp resp;
	int i;

	KUNIT_ASSERT_NOT_NULL(test, ctx);

	for (i = 0; i < ARRAY_SIZE(snp_guest_msg_descs); i++) {
		const struct snp_guest_msg_desc *desc = &snp_guest_msg_descs[i];
		struct snp_guest_msg_ioctl arg;
		u32 status = i ? SEV_RET_INVALID_GUEST : SEV_RET_SUCCESS;

		snp_guest_test_build_req(desc, &req);
		memset(&resp, 0xa5, sizeof(resp));
		ctx->firmware.status = status;
		arg = snp_guest_test_build_ioctl(desc, &req, &resp);

		KUNIT_ASSERT_EQ(test, snp_guest_test_submit(ctx, &arg, &req, &resp), 0);
		KUNIT_EXPECT_EQ(test, resp.status, status);
		KUNIT_EXPECT_MEMEQ(test, resp.rsvd, (u8[sizeof(resp.rsvd)]) {},
				   sizeof(resp.rsvd));
		KUNIT_EXPECT_EQ(test, ctx->firmware.req_type, desc->req_type);
		KUNIT_EXPECT_EQ(test, ctx->firmware.resp_type, desc->resp_type);
		KUNIT_EXPECT_EQ(test, ctx->firmware.version, desc->version);
		KUNIT_EXPECT_EQ(test, ctx->firmware.req_size, desc->req_size);
		KUNIT_EXPECT_EQ(test, ctx->firmware.seqno, (u64)(i * 2 + 1));
		KUNIT_EXPECT_MEMEQ(test, ctx->firmware.request, &req, desc->req_size);
		KUNIT_EXPECT_EQ(test, ctx->seqno, (u32)((i + 1) * 2));
		KUNIT_EXPECT_EQ(test, arg.exitinfo2, 0ULL);
	}

	KUNIT_EXPECT_EQ(test, ctx->firmware.calls,
			(unsigned int)ARRAY_SIZE(snp_guest_msg_descs));
	KUNIT_EXPECT_EQ(test, ctx->wiped_calls, 3U);
	KUNIT_EXPECT_TRUE(test, ctx->request_wiped);
}

static void snp_guest_test_rejects_before_transport(struct kunit *test)
{
	const struct snp_guest_msg_desc *desc = &snp_guest_msg_descs[1];
	struct snp_guest_test_ctx *ctx = snp_guest_test_alloc_ctx(test);
	union snp_guest_test_req req;
	struct snp_guest_msg_resp resp = {};
	struct snp_guest_msg_ioctl arg;

	KUNIT_ASSERT_NOT_NULL(test, ctx);
	snp_guest_test_build_req(desc, &req);
	req.set_migration_info.gctx_paddr |= 1;
	arg = snp_guest_test_build_ioctl(desc, &req, &resp);

	KUNIT_EXPECT_EQ(test, snp_guest_test_submit(ctx, &arg, &req, &resp), -EINVAL);
	KUNIT_EXPECT_EQ(test, ctx->firmware.calls, 0U);
	KUNIT_EXPECT_EQ(test, ctx->seqno, 0U);
	KUNIT_EXPECT_NOT_NULL(test, ctx->snp_dev.vmpck);
	KUNIT_EXPECT_EQ(test, ctx->wiped_calls, 1U);
	KUNIT_EXPECT_TRUE(test, ctx->request_wiped);

	req.set_migration_info.gctx_paddr &= PAGE_MASK;
	KUNIT_EXPECT_EQ(test, snp_guest_test_submit(ctx, &arg, &req, &resp), 0);
	KUNIT_EXPECT_EQ(test, ctx->firmware.calls, 1U);
	KUNIT_EXPECT_EQ(test, ctx->seqno, 2U);
	KUNIT_EXPECT_EQ(test, ctx->wiped_calls, 2U);
	KUNIT_EXPECT_TRUE(test, ctx->request_wiped);
}

static void snp_guest_test_bad_responses_disable_vmpck(struct kunit *test)
{
	static const enum snp_guest_test_fault faults[] = {
		SNP_GUEST_TEST_BAD_TYPE,
		SNP_GUEST_TEST_BAD_VERSION,
		SNP_GUEST_TEST_BAD_SEQUENCE,
		SNP_GUEST_TEST_SHORT_RESPONSE,
		SNP_GUEST_TEST_LONG_RESPONSE,
		SNP_GUEST_TEST_BAD_AUTHTAG,
		SNP_GUEST_TEST_BAD_RESERVED,
	};
	const struct snp_guest_msg_desc *desc = &snp_guest_msg_descs[0];
	int i;

	for (i = 0; i < ARRAY_SIZE(faults); i++) {
		struct snp_guest_test_ctx *ctx = snp_guest_test_alloc_ctx(test);
		union snp_guest_test_req req;
		struct snp_guest_msg_resp resp = {};
		struct snp_guest_msg_ioctl arg;
		unsigned int calls;

		KUNIT_ASSERT_NOT_NULL(test, ctx);
		snp_guest_test_build_req(desc, &req);
		ctx->firmware.fault = faults[i];
		arg = snp_guest_test_build_ioctl(desc, &req, &resp);

		KUNIT_EXPECT_EQ(test, snp_guest_test_submit(ctx, &arg, &req, &resp),
				-EBADMSG);
		KUNIT_EXPECT_NULL(test, ctx->snp_dev.vmpck);
		KUNIT_EXPECT_EQ(test, ctx->seqno, 2U);

		calls = ctx->firmware.calls;
		KUNIT_EXPECT_EQ(test, snp_guest_test_submit(ctx, &arg, &req, &resp),
				-ENOTTY);
		KUNIT_EXPECT_EQ(test, ctx->firmware.calls, calls);
		KUNIT_EXPECT_EQ(test, ctx->seqno, 2U);
	}
}

static void snp_guest_test_outer_error(struct kunit *test)
{
	const struct snp_guest_msg_desc *desc = &snp_guest_msg_descs[3];
	struct snp_guest_test_ctx *ctx = snp_guest_test_alloc_ctx(test);
	union snp_guest_test_req req;
	struct snp_guest_msg_resp resp = {};
	struct snp_guest_msg_ioctl arg;
	u64 exitinfo2 = SNP_GUEST_ERR(0, SEV_RET_INVALID_PARAM);

	KUNIT_ASSERT_NOT_NULL(test, ctx);
	snp_guest_test_build_req(desc, &req);
	ctx->firmware.transport_ret = -EIO;
	ctx->firmware.exitinfo2 = exitinfo2;
	arg = snp_guest_test_build_ioctl(desc, &req, &resp);

	KUNIT_EXPECT_EQ(test, snp_guest_test_submit(ctx, &arg, &req, &resp), -EIO);
	KUNIT_EXPECT_EQ(test, arg.exitinfo2, exitinfo2);
	KUNIT_EXPECT_NULL(test, ctx->snp_dev.vmpck);
	KUNIT_EXPECT_EQ(test, ctx->seqno, 2U);
	KUNIT_EXPECT_EQ(test, ctx->wiped_calls, 1U);
	KUNIT_EXPECT_TRUE(test, ctx->request_wiped);
}

static int snp_guest_test_init(struct kunit *test)
{
	struct device *dev;

	dev = kunit_device_register(test, "sev-guest-migration-test");
	if (IS_ERR(dev))
		return PTR_ERR(dev);

	test->priv = dev;
	return 0;
}

static struct kunit_case snp_guest_test_cases[] = {
	KUNIT_CASE(snp_guest_test_layout),
	KUNIT_CASE(snp_guest_test_allowlist),
	KUNIT_CASE(snp_guest_test_envelope_validation),
	KUNIT_CASE(snp_guest_test_request_validation),
	KUNIT_CASE(snp_guest_test_all_messages),
	KUNIT_CASE(snp_guest_test_rejects_before_transport),
	KUNIT_CASE(snp_guest_test_bad_responses_disable_vmpck),
	KUNIT_CASE(snp_guest_test_outer_error),
	{}
};

static struct kunit_suite snp_guest_test_suite = {
	.name = "sev-guest-migration-messages",
	.init = snp_guest_test_init,
	.test_cases = snp_guest_test_cases,
};

kunit_test_suite(snp_guest_test_suite);
