# hello-ma

This dependency-free troubleshooting tool issues all four migration-agent
`SNP_GUEST_MSG` requests through `/dev/sev-guest`: `VERIFY_REPORT`,
`SET_MIGRATION_INFO`, `SET_HANDOFF_SECRET`, and `REBIND`. With no argument,
`VERIFY_REPORT` sends a synthetic report containing a hello-world string;
firmware is expected to reject that report's contents. Pass a 0x4a0-byte
report file to exercise a real request.

Build and run:

```sh
cargo build --release --manifest-path tools/sev-guest/hello-ma/Cargo.toml
sudo tools/sev-guest/hello-ma/target/release/hello-ma verify-report [report.bin]
sudo dmesg | tail -100
```

`SET_MIGRATION_INFO` requires a page-aligned target guest-context physical
address, the migration role, and files containing the exact binary fields:

```sh
sudo tools/sev-guest/hello-ma/target/release/hello-ma \
  set-migration-info 0x2000 sending \
  report-id.bin migration-key.bin migration-data.bin
```

`report-id.bin` and `migration-key.bin` must each be 32 bytes.
`migration-data.bin` must be 64 bytes. The example fixes the algorithm to
AES-GCM-256 as required by the version 1 ABI. Use values belonging to a real
migration flow; arbitrary values should be rejected by firmware.

`SET_HANDOFF_SECRET` requires the target guest context, its report ID, and the
32-byte handoff secret:

```sh
sudo tools/sev-guest/hello-ma/target/release/hello-ma \
  set-handoff-secret 0x2000 report-id.bin handoff-secret.bin
```

`REBIND` requires the existing and replacement 32-byte handoff secrets.
Supplying the optional 64-byte migration-data file sets
`MIGRATION_DATA_VALID`; omitting it tells firmware to preserve the target's
existing migration data:

```sh
sudo tools/sev-guest/hello-ma/target/release/hello-ma \
  rebind 0x2000 report-id.bin handoff-secret.bin new-handoff-secret.bin \
  migration-data.bin
```

On a valid authenticated response, the tool prints the firmware status.
Status zero exits successfully. A nonzero firmware status is printed as an
error and becomes the process exit status. Firmware statuses larger than 255
cannot be represented by a Unix process exit status, so the full value is
printed and the process returns 255. Local validation and ioctl failures
return 1; command-line usage errors return 2.

The program temporarily enables
`/sys/module/sev_guest/parameters/unsafe_debug_plaintext`, performs the ioctl,
and restores its previous value. The kernel log includes the final request
type, framing metadata, and a hex dump of the payload immediately before
encryption.

**Warning:** plaintext diagnostics can expose migration keys, handoff
secrets, reports, and other confidential data. The parameter is root-only,
defaults to disabled, and should never be enabled on a production system.
