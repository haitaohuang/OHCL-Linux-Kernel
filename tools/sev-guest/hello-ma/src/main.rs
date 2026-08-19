// SPDX-License-Identifier: GPL-2.0-only

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::ExitCode;

const DEVICE: &str = "/dev/sev-guest";
const PLAINTEXT_LOG_PARAM: &str = "/sys/module/sev_guest/parameters/unsafe_debug_plaintext";

const SNP_GUEST_MSG_VERSION_1: u8 = 1;
const SNP_GUEST_MSG_VERIFY_REPORT_REQ: u8 = 32;
const SNP_GUEST_MSG_SET_MIGRATION_INFO_REQ: u8 = 34;
const SNP_GUEST_MSG_SET_HANDOFF_SECRET_REQ: u8 = 36;
const SNP_GUEST_MSG_REBIND_REQ: u8 = 38;
const SNP_VERIFY_REPORT_SIZE: usize = 0x4a0;
const SNP_MIGRATION_REPORT_ID_SIZE: usize = 32;
const SNP_MIGRATION_KEY_SIZE: usize = 32;
const SNP_MIGRATION_DATA_SIZE: usize = 64;
const SNP_HANDOFF_SECRET_SIZE: usize = 32;
const SNP_MIGRATION_ALG_AES_GCM_256: u64 = 3;
const SNP_MIGRATION_ROLE_SHIFT: u32 = 16;
const SNP_REBIND_MIGRATION_DATA_VALID: u64 = 0x800;

const IOC_WRITE: usize = 1;
const IOC_READ: usize = 2;
const IOC_TYPE_SHIFT: usize = 8;
const IOC_SIZE_SHIFT: usize = 16;
const IOC_DIR_SHIFT: usize = 30;

#[repr(C)]
struct SnpGuestMsgResponse {
    status: u32,
    reserved: [u8; 12],
}

#[repr(C)]
struct SnpGuestMsgIoctl {
    msg_type: u8,
    msg_version: u8,
    flags: u16,
    req_len: u32,
    resp_len: u32,
    reserved0: u32,
    req_data: u64,
    resp_data: u64,
    exitinfo2: u64,
    reserved1: [u64; 2],
}

#[repr(C)]
struct SnpSetMigrationInfoRequest {
    gctx_paddr: u64,
    report_id: [u8; SNP_MIGRATION_REPORT_ID_SIZE],
    migration_key: [u8; SNP_MIGRATION_KEY_SIZE],
    migration_data: [u8; SNP_MIGRATION_DATA_SIZE],
    control: u64,
}

#[repr(C)]
struct SnpSetHandoffSecretRequest {
    gctx_paddr: u64,
    report_id: [u8; SNP_MIGRATION_REPORT_ID_SIZE],
    handoff_secret: [u8; SNP_HANDOFF_SECRET_SIZE],
}

#[repr(C)]
struct SnpRebindRequest {
    gctx_paddr: u64,
    report_id: [u8; SNP_MIGRATION_REPORT_ID_SIZE],
    handoff_secret: [u8; SNP_HANDOFF_SECRET_SIZE],
    new_handoff_secret: [u8; SNP_HANDOFF_SECRET_SIZE],
    migration_data: [u8; SNP_MIGRATION_DATA_SIZE],
}

enum GuestMessage {
    VerifyReport(Box<[u8; SNP_VERIFY_REPORT_SIZE]>),
    SetMigrationInfo(Box<SnpSetMigrationInfoRequest>),
    SetHandoffSecret(Box<SnpSetHandoffSecretRequest>),
    Rebind(Box<SnpRebindRequest>),
}

impl GuestMessage {
    fn issue(&self, device: &File) -> io::Result<u32> {
        match self {
            Self::VerifyReport(report) => issue_guest_message(
                device,
                SNP_GUEST_MSG_VERIFY_REPORT_REQ,
                "VERIFY_REPORT",
                report.as_ref(),
            ),
            Self::SetMigrationInfo(request) => issue_guest_message(
                device,
                SNP_GUEST_MSG_SET_MIGRATION_INFO_REQ,
                "SET_MIGRATION_INFO",
                request.as_ref(),
            ),
            Self::SetHandoffSecret(request) => issue_guest_message(
                device,
                SNP_GUEST_MSG_SET_HANDOFF_SECRET_REQ,
                "SET_HANDOFF_SECRET",
                request.as_ref(),
            ),
            Self::Rebind(request) => {
                issue_guest_message(device, SNP_GUEST_MSG_REBIND_REQ, "REBIND", request.as_ref())
            }
        }
    }
}

const fn iowr(io_type: u8, number: u8, size: usize) -> usize {
    ((IOC_READ | IOC_WRITE) << IOC_DIR_SHIFT)
        | ((io_type as usize) << IOC_TYPE_SHIFT)
        | (number as usize)
        | (size << IOC_SIZE_SHIFT)
}

unsafe extern "C" {
    fn ioctl(fd: i32, request: usize, ...) -> i32;
}

struct PlaintextLogGuard {
    original: String,
}

impl PlaintextLogGuard {
    fn enable() -> io::Result<Self> {
        let original = fs::read_to_string(PLAINTEXT_LOG_PARAM)?;
        fs::write(PLAINTEXT_LOG_PARAM, "1\n")?;
        Ok(Self { original })
    }
}

impl Drop for PlaintextLogGuard {
    fn drop(&mut self) {
        if let Err(error) = fs::write(PLAINTEXT_LOG_PARAM, &self.original) {
            eprintln!("warning: failed to restore plaintext logging setting: {error}");
        }
    }
}

fn load_exact<const SIZE: usize>(path: &Path) -> io::Result<[u8; SIZE]> {
    let contents = fs::read(path)?;
    if contents.len() != SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} must contain exactly {} bytes, found {}",
                path.display(),
                SIZE,
                contents.len()
            ),
        ));
    }

    let mut data = [0u8; SIZE];
    data.copy_from_slice(&contents);
    Ok(data)
}

fn load_report(path: Option<&Path>) -> io::Result<[u8; SNP_VERIFY_REPORT_SIZE]> {
    if let Some(path) = path {
        return load_exact(path);
    }

    let mut report = [0u8; SNP_VERIFY_REPORT_SIZE];
    let hello = b"hello from hello-ma";
    report[..hello.len()].copy_from_slice(hello);
    eprintln!("using a synthetic report; firmware is expected to reject its contents");
    Ok(report)
}

fn issue_guest_message<T>(
    device: &File,
    message_type: u8,
    operation: &str,
    payload: &T,
) -> io::Result<u32> {
    let mut response = SnpGuestMsgResponse {
        status: 0,
        reserved: [0; 12],
    };
    let mut argument = SnpGuestMsgIoctl {
        msg_type: message_type,
        msg_version: SNP_GUEST_MSG_VERSION_1,
        flags: 0,
        req_len: std::mem::size_of::<T>() as u32,
        resp_len: std::mem::size_of::<SnpGuestMsgResponse>() as u32,
        reserved0: 0,
        req_data: (payload as *const T) as u64,
        resp_data: (&mut response as *mut SnpGuestMsgResponse) as u64,
        exitinfo2: 0,
        reserved1: [0; 2],
    };
    let request = iowr(b'S', 4, std::mem::size_of::<SnpGuestMsgIoctl>());

    // The kernel copies both pointed-to buffers during this synchronous call.
    let result = unsafe { ioctl(device.as_raw_fd(), request, &mut argument) };
    if result < 0 {
        let error = io::Error::last_os_error();
        eprintln!(
            "SNP_GUEST_MSG {operation} ioctl failed: exitinfo2={:#018x}",
            argument.exitinfo2
        );
        return Err(error);
    }

    if response.status == 0 {
        println!(
            "SNP_GUEST_MSG {operation} succeeded: status={:#010x}, exitinfo2={:#018x}",
            response.status, argument.exitinfo2,
        );
    } else {
        eprintln!(
            "SNP_GUEST_MSG {operation} firmware error: status={:#010x}, exitinfo2={:#018x}",
            response.status, argument.exitinfo2,
        );
    }

    Ok(response.status)
}

fn parse_gctx_paddr(value: &str) -> io::Result<u64> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    let address = u64::from_str_radix(value, 16).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid hexadecimal GCTX address: {error}"),
        )
    })?;

    if address & 0xfff != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "GCTX address must be 4 KiB aligned",
        ));
    }

    Ok(address)
}

fn parse_role(value: &str) -> io::Result<u64> {
    match value {
        "sending" => Ok(0),
        "receiving" => Ok(1),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "role must be either 'sending' or 'receiving'",
        )),
    }
}

fn usage(program: &str) {
    eprintln!(
        "usage:\n  {program} verify-report [report.bin]\n  \
         {program} set-migration-info <gctx-paddr> <sending|receiving> \
         <report-id.bin> <migration-key.bin> <migration-data.bin>\n  \
         {program} set-handoff-secret <gctx-paddr> <report-id.bin> \
         <handoff-secret.bin>\n  \
         {program} rebind <gctx-paddr> <report-id.bin> <handoff-secret.bin> \
         <new-handoff-secret.bin> [migration-data.bin]"
    );
}

fn run() -> io::Result<u32> {
    if std::mem::size_of::<SnpGuestMsgIoctl>() != 0x38 {
        return Err(io::Error::other("unexpected snp_guest_msg_ioctl layout"));
    }
    if std::mem::size_of::<SnpSetMigrationInfoRequest>() != 0x90 {
        return Err(io::Error::other(
            "unexpected snp_set_migration_info_req layout",
        ));
    }
    if std::mem::size_of::<SnpSetHandoffSecretRequest>() != 0x48 {
        return Err(io::Error::other(
            "unexpected snp_set_handoff_secret_req layout",
        ));
    }
    if std::mem::size_of::<SnpRebindRequest>() != 0xa8 {
        return Err(io::Error::other("unexpected snp_rebind_req layout"));
    }

    let arguments: Vec<String> = env::args().collect();
    let program = arguments.first().map(String::as_str).unwrap_or("hello-ma");
    let operation = match arguments.get(1).map(String::as_str) {
        None | Some("verify-report") if arguments.len() <= 3 => {
            let report = load_report(arguments.get(2).map(Path::new))?;
            GuestMessage::VerifyReport(Box::new(report))
        }
        Some("set-migration-info") if arguments.len() == 7 => {
            let role = parse_role(&arguments[3])?;
            let request = SnpSetMigrationInfoRequest {
                gctx_paddr: parse_gctx_paddr(&arguments[2])?,
                report_id: load_exact(Path::new(&arguments[4]))?,
                migration_key: load_exact(Path::new(&arguments[5]))?,
                migration_data: load_exact(Path::new(&arguments[6]))?,
                control: SNP_MIGRATION_ALG_AES_GCM_256 | (role << SNP_MIGRATION_ROLE_SHIFT),
            };
            GuestMessage::SetMigrationInfo(Box::new(request))
        }
        Some("set-handoff-secret") if arguments.len() == 5 => {
            let request = SnpSetHandoffSecretRequest {
                gctx_paddr: parse_gctx_paddr(&arguments[2])?,
                report_id: load_exact(Path::new(&arguments[3]))?,
                handoff_secret: load_exact(Path::new(&arguments[4]))?,
            };
            GuestMessage::SetHandoffSecret(Box::new(request))
        }
        Some("rebind") if arguments.len() == 6 || arguments.len() == 7 => {
            let mut gctx_paddr = parse_gctx_paddr(&arguments[2])?;
            let migration_data = if let Some(path) = arguments.get(6) {
                gctx_paddr |= SNP_REBIND_MIGRATION_DATA_VALID;
                load_exact(Path::new(path))?
            } else {
                [0; SNP_MIGRATION_DATA_SIZE]
            };
            let request = SnpRebindRequest {
                gctx_paddr,
                report_id: load_exact(Path::new(&arguments[3]))?,
                handoff_secret: load_exact(Path::new(&arguments[4]))?,
                new_handoff_secret: load_exact(Path::new(&arguments[5]))?,
                migration_data,
            };
            GuestMessage::Rebind(Box::new(request))
        }
        _ => {
            usage(program);
            std::process::exit(2);
        }
    };

    let device = OpenOptions::new().read(true).write(true).open(DEVICE)?;
    let _logging = PlaintextLogGuard::enable().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "cannot enable {PLAINTEXT_LOG_PARAM}; run as root with the updated kernel: {error}"
            ),
        )
    })?;

    operation.issue(&device)
}

fn main() -> ExitCode {
    match run() {
        Ok(status) if status <= u8::MAX.into() => ExitCode::from(status as u8),
        Ok(status) => {
            eprintln!(
                "firmware status {status:#010x} cannot be represented as a process exit status; returning 255"
            );
            ExitCode::from(255)
        }
        Err(error) => {
            eprintln!("hello-ma: {error}");
            ExitCode::FAILURE
        }
    }
}
