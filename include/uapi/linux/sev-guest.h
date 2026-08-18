/* SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note */
/*
 * Userspace interface for AMD SEV and SNP guest driver.
 *
 * Copyright (C) 2021 Advanced Micro Devices, Inc.
 *
 * Author: Brijesh Singh <brijesh.singh@amd.com>
 *
 * SEV API specification is available at: https://developer.amd.com/sev/
 */

#ifndef __UAPI_LINUX_SEV_GUEST_H_
#define __UAPI_LINUX_SEV_GUEST_H_

#include <linux/types.h>

#define SNP_REPORT_USER_DATA_SIZE 64

#define SNP_GUEST_MSG_VERSION_1			1

#define SNP_GUEST_MSG_VERIFY_REPORT_REQ		32
#define SNP_GUEST_MSG_VERIFY_REPORT_RSP		33
#define SNP_GUEST_MSG_SET_MIGRATION_INFO_REQ	34
#define SNP_GUEST_MSG_SET_MIGRATION_INFO_RSP	35
#define SNP_GUEST_MSG_SET_HANDOFF_SECRET_REQ	36
#define SNP_GUEST_MSG_SET_HANDOFF_SECRET_RSP	37
#define SNP_GUEST_MSG_REBIND_REQ		38
#define SNP_GUEST_MSG_REBIND_RSP		39

#define SNP_VERIFY_REPORT_SIZE			0x4a0
#define SNP_MIGRATION_REPORT_ID_SIZE		32
#define SNP_MIGRATION_KEY_SIZE			32
#define SNP_MIGRATION_DATA_SIZE			64
#define SNP_HANDOFF_SECRET_SIZE			32

#define SNP_MIGRATION_ALG_AES_GCM_256		3
#define SNP_MIGRATION_ROLE_SENDING		0
#define SNP_MIGRATION_ROLE_RECEIVING		1
#define SNP_MIGRATION_INFO_ALG_MASK		0x000000000000ffffULL
#define SNP_MIGRATION_INFO_ROLE_SHIFT		16
#define SNP_MIGRATION_INFO_ROLE_MASK		0x0000000000010000ULL
#define SNP_MIGRATION_INFO_RSVD_MASK		0xfffffffffffe0000ULL

#define SNP_REBIND_MIGRATION_DATA_VALID		0x0000000000000800ULL
#define SNP_REBIND_GCTX_PADDR_MASK		0xfffffffffffff000ULL
#define SNP_REBIND_RSVD_MASK			0x00000000000007ffULL

struct snp_report_req {
	/* user data that should be included in the report */
	__u8 user_data[SNP_REPORT_USER_DATA_SIZE];

	/* The vmpl level to be included in the report */
	__u32 vmpl;

	/* Must be zero filled */
	__u8 rsvd[28];
};

struct snp_report_resp {
	/* response data, see SEV-SNP spec for the format */
	__u8 data[4000];
};

struct snp_derived_key_req {
	__u32 root_key_select;
	__u32 rsvd;
	__u64 guest_field_select;
	__u32 vmpl;
	__u32 guest_svn;
	__u64 tcb_version;
};

struct snp_derived_key_resp {
	/* response data, see SEV-SNP spec for the format */
	__u8 data[64];
};

struct snp_guest_request_ioctl {
	/* message version number (must be non-zero) */
	__u8 msg_version;

	/* Request and response structure address */
	__u64 req_data;
	__u64 resp_data;

	/* bits[63:32]: VMM error code, bits[31:0] firmware error code (see psp-sev.h) */
	union {
		__u64 exitinfo2;
		struct {
			__u32 fw_error;
			__u32 vmm_error;
		};
	};
};

struct snp_ext_report_req {
	struct snp_report_req data;

	/* where to copy the certificate blob */
	__u64 certs_address;

	/* length of the certificate blob */
	__u32 certs_len;
};

struct snp_verify_report_req {
	__u8 report[SNP_VERIFY_REPORT_SIZE];
} __attribute__((__packed__));

struct snp_set_migration_info_req {
	__u64 gctx_paddr;
	__u8 report_id[SNP_MIGRATION_REPORT_ID_SIZE];
	__u8 migration_key[SNP_MIGRATION_KEY_SIZE];
	__u8 migration_data[SNP_MIGRATION_DATA_SIZE];
	__u64 control;
} __attribute__((__packed__));

struct snp_set_handoff_secret_req {
	__u64 gctx_paddr;
	__u8 report_id[SNP_MIGRATION_REPORT_ID_SIZE];
	__u8 handoff_secret[SNP_HANDOFF_SECRET_SIZE];
} __attribute__((__packed__));

struct snp_rebind_req {
	/* GCTX_PADDR in bits 63:12, MIGRATION_DATA_VALID in bit 11 */
	__u64 gctx_paddr;
	__u8 report_id[SNP_MIGRATION_REPORT_ID_SIZE];
	__u8 handoff_secret[SNP_HANDOFF_SECRET_SIZE];
	__u8 new_handoff_secret[SNP_HANDOFF_SECRET_SIZE];
	__u8 migration_data[SNP_MIGRATION_DATA_SIZE];
} __attribute__((__packed__));

struct snp_guest_msg_resp {
	__u32 status;
	__u8 rsvd[12];
} __attribute__((__packed__));

struct snp_guest_msg_ioctl {
	__u8 msg_type;
	__u8 msg_version;
	__u16 flags;
	__u32 req_len;
	__u32 resp_len;
	__u32 rsvd0;
	__u64 req_data;
	__u64 resp_data;

	/* bits[63:32]: VMM error code, bits[31:0] firmware error code */
	union {
		__u64 exitinfo2;
		struct {
			__u32 fw_error;
			__u32 vmm_error;
		};
	};

	__u64 rsvd1[2];
};

#define SNP_GUEST_REQ_IOC_TYPE	'S'

/* Get SNP attestation report */
#define SNP_GET_REPORT _IOWR(SNP_GUEST_REQ_IOC_TYPE, 0x0, struct snp_guest_request_ioctl)

/* Get a derived key from the root */
#define SNP_GET_DERIVED_KEY _IOWR(SNP_GUEST_REQ_IOC_TYPE, 0x1, struct snp_guest_request_ioctl)

/* Get SNP extended report as defined in the GHCB specification version 2. */
#define SNP_GET_EXT_REPORT _IOWR(SNP_GUEST_REQ_IOC_TYPE, 0x2, struct snp_guest_request_ioctl)

/* Issue an allowlisted SNP migration-agent guest message. */
#define SNP_GUEST_MSG _IOWR(SNP_GUEST_REQ_IOC_TYPE, 0x4, struct snp_guest_msg_ioctl)

/* Guest message request EXIT_INFO_2 constants */
#define SNP_GUEST_FW_ERR_MASK		GENMASK_ULL(31, 0)
#define SNP_GUEST_VMM_ERR_SHIFT		32
#define SNP_GUEST_VMM_ERR(x)		(((u64)x) << SNP_GUEST_VMM_ERR_SHIFT)
#define SNP_GUEST_FW_ERR(x)		((x) & SNP_GUEST_FW_ERR_MASK)
#define SNP_GUEST_ERR(vmm_err, fw_err)	(SNP_GUEST_VMM_ERR(vmm_err) | \
					 SNP_GUEST_FW_ERR(fw_err))

#define SNP_GUEST_VMM_ERR_INVALID_LEN	1
#define SNP_GUEST_VMM_ERR_BUSY		2

#endif /* __UAPI_LINUX_SEV_GUEST_H_ */
