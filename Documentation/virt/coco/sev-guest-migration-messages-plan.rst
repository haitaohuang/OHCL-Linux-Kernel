.. SPDX-License-Identifier: GPL-2.0

==================================================
SEV-SNP Migration-Agent Guest Message Support Plan
==================================================

Purpose
========

This document plans Linux guest-side support for exactly four SEV-SNP
migration-agent (MA) messages:

* ``MSG_VERIFY_REPORT``
* ``MSG_SET_MIGRATION_INFO``
* ``MSG_SET_HANDOFF_SECRET``
* ``MSG_REBIND``

The plan covers their UAPI, the ``sev-guest`` driver changes, a KUnit-only
firmware simulator, unit tests, and the companion MA -> Underhill -> Azure
Host OS integration test.  It does not implement the complete live migration
protocol.

Source priority
===============

The proposed ABI is based on these sources, in descending order of authority:

1. *Venice Live Migration*, revision 0.52, February 2026:

   * section 3.4.1, pages 78--82, for payloads and behavior;
   * section 3.4.2.13, pages 91--92, for encodings and versions;
   * sections 3.5 and 3.6, pages 93--100, for host prerequisites; and
   * section 2.6.12, pages 44--46, for MA handoff.

2. *ARG LM Microsoft Review*, January 2026, pages 49--50 and 64--68,
   for migration, recovery, and handoff call-flow confirmation.
3. *SEV Secure Nested Paging Firmware ABI Specification*, revision 1.58,
   for the standard secrets page, VMPCK generation, guest-message header, and
   ``SNP_GUEST_REQUEST`` sequence rules.
4. ``~/migration_messages.md``, which extracts the four message descriptions.

Revision 0.52 takes precedence over the January review deck.  Where revision
0.52 is internally inconsistent, the implementation assumptions in
`Specification resolutions and remaining confirmations`_ apply.

Scope
=====

In scope
--------

* Publish fixed-width request and response payloads for the four messages.
* Add one allowlisted, length-aware ioctl for issuing them through
  ``/dev/sev-guest``.
* Route them through the existing encrypted ``SNP_GUEST_REQUEST`` path.
* Validate fields whose validity is knowable inside the guest.
* Preserve firmware ownership of guest-context, binding, report identity,
  guest-state, and secret checks.
* Add an injected transport interface and KUnit-only firmware simulator for
  only these four message pairs; it does not emulate an SNP platform.
* Add the matching OpenVMM ``sev_guest_device`` calls used by MA software in
  Underhill.
* Add a test-only Azure Host OS firmware backend and a Petri integration test
  that prove all four requests cross the MA, Underhill Linux, Hyper-V, and
  Host OS boundary on an older SNP platform whose firmware lacks these
  messages.  Only types 32--39 bypass the physical PSP.
* Document the UAPI, security boundary, and host prerequisites.

Out of scope
------------

* ARG-only ``MSG_ACTIVATE`` and ``MSG_SWITCH``.
* All other ARG-only messages in the 151--172 encoding range.
* Legacy ``MSG_EXPORT``, ``MSG_IMPORT``, ``MSG_ABSORB``, and ``MSG_VMRK``
  exposure.
* ARG command submission, page export/import, dirty tracking, blackout,
  commit, abort, and complete live migration orchestration.
* A production software firmware emulator or a simulator selectable in a
  production kernel or Host OS.
* Host ``SNP_LAUNCH_START_EX``, feature discovery, ARG lifecycle, and MA
  binding UAPIs.  These are real-hardware prerequisites, but are a separate
  host-side patch set.
* KVM host support.  The deployment target in this plan is Underhill on Azure
  Hyper-V, not a KVM host.

Deployment identity and trust boundary
======================================

This plan assumes a dedicated VM that runs only the MA service and the minimal
Underhill/OpenHCL kernel and control-plane components needed to support it.
No customer workload or general-purpose workload userspace runs in this VM.
The MA shares the VM's SNP guest context, ASID, execution VMPL, production
VMPCK selection, and message sequence counters.  There is no separate MA VMPL
and no process-specific VMPCK.

The Underhill/MA partition is itself launched as the migration-agent guest
context.  Every target workload remains in a different SNP guest context and
ASID, and the host links that target context to the Underhill/MA context with
``SNP_LAUNCH_START_EX`` and ``MA_GCTX_PADDR``.  This distinction is required:
``SET_HANDOFF_SECRET`` and ``REBIND`` reject a target ``GCTX_PADDR`` that
identifies the caller's own guest context.

VTL2 identifies where the service runs in the Hyper-V architecture; it does
not give the MA a distinct SNP VMPL from the Underhill kernel.  Target
workloads run in separate VMs and SNP guest contexts.  They must not receive a
relay for the MA VM's ``/dev/sev-guest`` device, an MA RPC that exposes these
four operations, mappings of MA memory, or migration secrets.  The VM
boundary, rather than VMPL separation within Underhill, hides the MA from
workloads.

In the target OpenHCL SNP paravisor configuration, VTL2/Underhill runs at
VMPL0, while OpenHCL maps lower VTL1 to VMPL1 and VTL0 to VMPL2.  This is an
OpenHCL launch mapping, not a general architectural equivalence between VTL
and VMPL numbers.  The MA VM must verify VMPL0 at boot through
``/sys/devices/system/cpu/sev/vmpl`` or the kernel's
``SNP running at VMPL0`` log.  With the default ``sev-guest`` selection, the
single key used and exposed by the terminal integration test is therefore
VMPCK0.

Firmware authenticates the calling SNP guest context and ASID, not the Linux
process that opened ``/dev/sev-guest``.  Consequently, all code in the
Underhill/MA partition that can access the device is inside the MA trust
boundary.  The production image must:

* include the MA service in the measured or otherwise authenticated OpenHCL
  software chain;
* restrict the device node and any MA control socket to the MA service and
  explicitly approved Underhill components;
* avoid passing the device file descriptor into workload-facing services; and
* treat a compromised Underhill kernel or privileged process as a compromised
  MA.

The production path has one selected VMPCK failure domain.  The driver's
global mutex serializes guest requests and sequence-counter updates, but a
response authentication or framing failure can disable that selected VMPCK
for the entire MA VM.  Production code must not attempt to recover by reusing
a possibly desynchronized VMPCK.

The older-firmware integration test may expose this same selected VMPCK to the
host fake because the VM is disposable and contains only the MA.  Existing
messages use that key with the physical PSP before simulation is armed.  Once
the fake answers the first type 32--39 request, the fake and guest counters
advance while the PSP counter does not.  No existing guest request may use
that VMPCK afterward; the new-message phase is terminal and ends by destroying
the VM.

Restarting only the MA userspace process does not constitute firmware MA
handoff because the caller guest context and ASID are unchanged.  ``REBIND``
is needed when Underhill/MA is relaunched or replaced with a new SNP guest
context, not for an ordinary process restart in the existing context.

Existing Linux path
===================

Current message exposure
------------------------

``include/uapi/linux/sev-guest.h`` exposes three ioctls:

* ``SNP_GET_REPORT`` sends ``SNP_MSG_REPORT_REQ`` (5).
* ``SNP_GET_DERIVED_KEY`` sends ``SNP_MSG_KEY_REQ`` (3).
* ``SNP_GET_EXT_REPORT`` sends ``SNP_MSG_REPORT_REQ`` (5) with the extended
  GHCB transport for host-provided certificates.

``arch/x86/include/asm/sev.h`` also names CPUID and legacy migration message
encodings through 14, but those messages are not exposed through
``/dev/sev-guest``.

.. list-table::
   :header-rows: 1
   :widths: 18 28 30 24

   * - IDs
     - Existing pair
     - Linux use
     - UAPI exposure
   * - 1 / 2
     - ``CPUID_REQ`` / ``CPUID_RSP``
     - Internal enum names only
     - None
   * - 3 / 4
     - ``KEY_REQ`` / ``KEY_RSP``
     - Derived-key handler
     - ``SNP_GET_DERIVED_KEY`` (``0x1``)
   * - 5 / 6
     - ``REPORT_REQ`` / ``REPORT_RSP``
     - Standard and extended-report handlers
     - ``SNP_GET_REPORT`` (``0x0``) and
       ``SNP_GET_EXT_REPORT`` (``0x2``)
   * - 7 / 8
     - ``EXPORT_REQ`` / ``EXPORT_RSP``
     - Internal enum names only
     - None
   * - 9 / 10
     - ``IMPORT_REQ`` / ``IMPORT_RSP``
     - Internal enum names only
     - None
   * - 11 / 12
     - ``ABSORB_REQ`` / ``ABSORB_RSP``
     - Internal enum names only
     - None
   * - 13 / 14
     - ``VMRK_REQ`` / ``VMRK_RSP``
     - Internal enum names only
     - None

Only pairs 3/4 and 5/6 are dispatched by ``sev-guest.c`` today.  Merely
having an enum name does not make the other pairs supported or callable.  The
new ioctl must not make IDs 1, 2, or 7--14 reachable.

The downstream OpenHCL ``sev-guest`` UAPI also assigns ioctl number ``0x3`` to
``TIO_GUEST_REQUEST`` when TIO support is enabled.  That allocation is not in
this source tree, but it is consumed by
``support/sev_guest_device/src/lib.rs`` in OpenVMM and must be preserved.

Azure deployment transport trace
--------------------------------

The target deployment path is:

::

   MA service in the Underhill/OpenHCL partition (VTL2 userspace)
     -> OpenVMM support/sev_guest_device
     -> /dev/sev-guest in Underhill Linux
     -> snp_guest_ioctl()
     -> handle_guest_request()
     -> snp_issue_guest_request()
     -> GHCB SVM_VMGEXIT_GUEST_REQUEST
     -> Azure Hyper-V / Host OS SNP guest-request handling
     -> PSP SNP_GUEST_REQUEST
     -> SNP firmware

The request and response payloads are encrypted and authenticated with a
VMPCK before leaving Underhill Linux.  Hyper-V and the Host OS forward opaque
request and response pages; firmware authenticates and dispatches the message
type.  The MA does not own a separate VMPCK: ``sev-guest`` uses the VMPCK
selected for the Underhill partition's execution VMPL.  The integration test
exports that same key to the fake only after all existing-message activity is
quiesced.  Underhill userspace is not a second forwarding hop after the
ioctl: ``sev_guest_device`` enters the Underhill kernel, and the kernel emits
the GHCB exit directly.

``arch/x86/kvm/svm/sev.c`` is not on this path and is not a target of this
plan.  ``arch/x86/coco/sev/core.c`` remains the production guest-side GHCB
transport and needs no message-specific change because the encrypted message
header carries the new type.

Version 1 wire contract
=======================

All four request/response pairs use message version 1.

.. list-table::
   :header-rows: 1
   :widths: 28 12 12 16 16

   * - Operation
     - Request
     - Response
     - Request bytes
     - Response bytes
   * - ``VERIFY_REPORT``
     - 32
     - 33
     - ``0x4a0``
     - ``0x10``
   * - ``SET_MIGRATION_INFO``
     - 34
     - 35
     - ``0x90``
     - ``0x10``
   * - ``SET_HANDOFF_SECRET``
     - 36
     - 37
     - ``0x48``
     - ``0x10``
   * - ``REBIND``
     - 38
     - 39
     - ``0xa8``
     - ``0x10``

The common version 1 response is:

.. list-table::
   :header-rows: 1
   :widths: 20 20 60

   * - Offset
     - Size
     - Field
   * - ``0x00``
     - 4
     - Firmware ``STATUS``
   * - ``0x04``
     - 12
     - Reserved, must be zero

Firmware status is part of the authenticated response payload.  A nonzero
payload status does not make the ioctl fail.  Negative ioctl returns remain
reserved for UAPI validation, copy, transport, timeout, encryption,
authentication, and response-framing failures.  Outer firmware and VMM errors
continue to be returned in ``exitinfo2``.

Request layouts
---------------

``VERIFY_REPORT``
~~~~~~~~~~~~~~~~~

The request contains one complete, current-format SNP attestation report:

.. list-table::
   :header-rows: 1
   :widths: 20 20 60

   * - Offset
     - Size
     - Field
   * - ``0x00``
     - ``0x4a0``
     - Raw SNP attestation report

The kernel checks only the fixed version 1 payload size.  It does not parse the
embedded report version, select a signing key, or verify the signature.
Firmware owns those decisions.  The documented response statuses are
``SUCCESS``, ``BAD_SIGNATURE``, and ``INVALID_KEY``.

``SET_MIGRATION_INFO``
~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 20 20 60

   * - Offset
     - Size
     - Field
   * - ``0x00``
     - 8
     - Page-aligned target ``GCTX_PADDR``
   * - ``0x08``
     - 32
     - Target guest ``REPORT_ID``
   * - ``0x28``
     - 32
     - ``MIGRATION_KEY``
   * - ``0x48``
     - 64
     - ``MIGRATION_DATA``
   * - ``0x88``
     - 8
     - Control word: COSE ``ALG`` in bits 15:0,
       ``MIGRATION_ROLE`` in bit 16, bits 63:17 reserved

The only version 1 algorithm accepted by the guest validator is COSE
AES-GCM-256, value 3.  The role is sending (0) or receiving (1).

``SET_HANDOFF_SECRET``
~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 20 20 60

   * - Offset
     - Size
     - Field
   * - ``0x00``
     - 8
     - Page-aligned target ``GCTX_PADDR``
   * - ``0x08``
     - 32
     - Target guest ``REPORT_ID``
   * - ``0x28``
     - 32
     - ``HANDOFF_SECRET``

``REBIND``
~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 20 20 60

   * - Offset
     - Size
     - Field
   * - ``0x00``
     - 8
     - Target ``GCTX_PADDR`` in bits 63:12,
       ``MIGRATION_DATA_VALID`` in bit 11, bits 10:0 reserved
   * - ``0x08``
     - 32
     - Target guest ``REPORT_ID``
   * - ``0x28``
     - 32
     - Existing ``HANDOFF_SECRET``
   * - ``0x48``
     - 32
     - ``NEW_HANDOFF_SECRET``
   * - ``0x68``
     - 64
     - Optional ``MIGRATION_DATA``

If ``MIGRATION_DATA_VALID`` is zero, firmware and the simulator leave the
target guest's existing migration data unchanged.

Specification resolutions and remaining confirmations
=======================================================

Numeric encodings and message versions
---------------------------------------

Revision 0.52 explicitly assigns request/response encodings 32--39 and version
1.  The implementation must use explicit values rather than extending the
current enum implicitly.  Tests must verify every pair.

``SET_MIGRATION_INFO`` offset
-----------------------------

The 64-byte ``MIGRATION_DATA`` at ``0x48`` ends at ``0x87``.  This plan places
the following 8-byte control word at ``0x88`` and makes the request ``0x90``
bytes.  The ``0x8c`` offset printed in revision 0.52 is treated as a
specification typo, not as an undocumented four-byte hole followed by an
unaligned 64-bit field.

Response sizes
--------------

Revision 0.52 explicitly shows the 16-byte layout only for
``VERIFY_REPORT_RSP`` and omits trailing reserved bytes from the other three
response tables.  This plan applies the same 16-byte status response to all
four pairs.  The shared response type prevents four superficially different
UAPI structures from diverging.

``VERIFY_REPORT`` report versions
---------------------------------

Version 1 accepts one ``0x4a0``-byte current-format SNP report.  Revision 0.52
does not normatively list accepted embedded report versions or a status for an
unsupported embedded version.  Linux therefore does not invent that policy:
it validates the outer payload length and passes the report unchanged.

``REBIND`` secret destination
-----------------------------

The action text says to store ``NEW_HANDOFF_SECRET`` in the caller MA context,
while the command reads the current secret from the target guest context and
``SET_HANDOFF_SECRET`` also writes the target guest context.  For a subsequent
rebind to authenticate correctly, this plan treats the target guest context as
the destination of ``NEW_HANDOFF_SECRET``.  The simulator and semantic tests
encode that behavior.

These four interpretations should be recorded in an AMD specification erratum
or confirmed against the target firmware before the UAPI is frozen.  The
numeric encodings and message version do not need such confirmation.

UAPI design
===========

One allowlisted ioctl
---------------------

Add ``SNP_GUEST_MSG`` at ioctl number ``0x4``.  Do not use ``0x3``: the
downstream OpenHCL UAPI already assigns ``0x3`` to ``TIO_GUEST_REQUEST``.
Before posting the UAPI patch, verify ``0x4`` against the exact downstream
kernel branch used to build the OpenHCL image and reserve the same value in
both trees.  Its fixed-width envelope will contain:

* request message type;
* firmware message version;
* request and response byte lengths;
* request and response userspace addresses;
* flags, initially required to be zero;
* reserved extension fields, initially required to be zero; and
* the existing ``exitinfo2`` firmware/VMM result union.

The ioctl is generic only at the transport envelope.  It is not a raw firmware
pass-through.  A descriptor indexed by ``(request type, message version)``
must allow exactly the four version 1 requests and must prescribe:

* the expected response type;
* exact request and response lengths;
* a request validator; and
* whether the request contains sensitive material.

This allows a future message version or a future reviewed message to add one
descriptor without adding another ioctl or weakening the allowlist.  Explicit
response types avoid baking ``response = request + 1`` into the new UAPI.

Typed payloads
--------------

Add these fixed-width UAPI structures:

* ``struct snp_verify_report_req``;
* ``struct snp_set_migration_info_req``;
* ``struct snp_set_handoff_secret_req``;
* ``struct snp_rebind_req``;
* ``struct snp_guest_msg_resp``; and
* ``struct snp_guest_msg_ioctl``.

The five firmware wire payloads are packed and checked against their specified
offsets.  The ioctl envelope is naturally aligned and uses explicit reserved
fields so pointers and 64-bit results are not unaligned.

Use integer control words and masks rather than C bitfields.  Publish constants
for message encodings, version 1, field sizes, ``MIGRATION_ROLE``,
``MIGRATION_DATA_VALID``, and COSE AES-GCM-256.

The existing ``struct snp_guest_request_ioctl`` and three existing ioctls
remain unchanged.

Guest-side validation boundary
------------------------------

Validation must finish before a message sequence number is consumed.

Common validation:

* message type and version are allowlisted;
* request and response lengths exactly match the descriptor;
* pointers required for a nonempty payload are nonzero;
* ioctl flags and reserved fields are zero; and
* payload lengths fit in one ``struct snp_guest_msg`` payload.

Message-specific validation:

* ``VERIFY_REPORT``: exact report payload size;
* ``SET_MIGRATION_INFO``: page-aligned ``GCTX_PADDR``, zero reserved control
  bits, role in range, and COSE algorithm 3;
* ``SET_HANDOFF_SECRET``: page-aligned ``GCTX_PADDR``; and
* ``REBIND``: only bit 11 may be set below the page address.

Linux must not attempt to validate whether:

* a system physical address identifies a donated context page;
* the caller MA is linked to the target guest;
* a ``REPORT_ID`` belongs to that context;
* the target is in an allowed guest or migration state;
* a handoff secret matches; or
* a report has a valid VCEK signature.

Those checks depend on protected firmware state and remain firmware
responsibilities.

Linux also cannot determine that the calling process is the MA.  Possession
of an authorized ``/dev/sev-guest`` file descriptor represents authority to
act as the Underhill/MA guest context.  Process authorization and workload
isolation are deployment policy; firmware still enforces that the caller
guest context is linked to each target.

Driver implementation
=====================

Descriptor-driven dispatch
--------------------------

Add a constant descriptor table for the four version 1 requests.  The ioctl
handler will:

1. copy and validate the ioctl envelope;
2. find the exact ``(type, version)`` descriptor;
3. allocate zeroed kernel request and response buffers;
4. copy and validate the typed request;
5. call the existing encrypted request path using
   ``SVM_VMGEXIT_GUEST_REQUEST``;
6. require the authenticated response type, version, and payload size from the
   descriptor;
7. copy the complete typed response to userspace; and
8. explicitly erase sensitive request storage on every exit path.

The permanent request union in ``struct snp_guest_dev`` should not grow to the
largest new payload.  Per-call allocation keeps unrelated ioctls small and
makes future descriptor sizes independent of device state.

The migration key and both handoff secrets must be erased after success,
validation failure after copy, transport failure, malformed response, and
userspace copy failure.  Use sensitive-freeing helpers where possible and
``memzero_explicit()`` for any non-owning staging buffer.

Transport injection
-------------------

Replace the direct call to ``snp_issue_guest_request()`` inside the request
engine with a per-device, immutable transport operation:

* production devices use a GHCB transport wrapper that calls
  ``snp_issue_guest_request()`` unchanged; and
* KUnit contexts inject the simulated firmware transport.

The operation is internal; there is no module parameter, runtime debug switch,
or production UAPI for selecting the simulator.  Existing report and
derived-key operations continue to use the production transport and retain
their current behavior.

Older-firmware terminal test mode
---------------------------------

SNP does not define a special testing VMPCK.  The public SNP ABI defines four
ordinary 256-bit VMPCKs, all generated by firmware using a CSRNG.
``MSG_VMPCK`` selects one of those keys, and Linux's ``vmpck_id`` module
parameter selects another ordinary VMPCK; neither mechanism makes the key
host-readable or test-only.  Deterministic keys used by KUnit or emulators are
software test fixtures, not an SNP firmware feature.

The integration test runs in a real SNP-protected MA VM, so it must not
replace SNP discovery, the secrets page, shared-page transitions, GHCB, or the
physical PSP path used before the simulated phase.  A second VMPCK is
unnecessary for this dedicated, disposable VM.  The four new messages use the
same VMPCK, crypto context, and secrets-page counter already selected by
``sev-guest``.

The test transition is one-way:

1. finish any existing report, derived-key, or other real-PSP guest requests;
2. quiesce all ``/dev/sev-guest`` callers and arm the per-VM Host OS fixture;
3. export the selected VMPCK ID, key, and current sequence counter;
4. enter terminal migration-message test mode;
5. allow only the four new request types through ``SNP_GUEST_MSG``; and
6. destroy the VM after the success, status, and fault cases complete.

Once the fake returns the first response, the guest and fake counters advance
but the physical PSP's counter for that VMPCK does not.  The test kernel must
therefore reject every existing guest-message ioctl after entering terminal
mode, before it consumes a sequence number.  There is no supported transition
back to the physical PSP and no attempt to resynchronize counters.

The host cannot normally read a PSP-generated VMPCK.  A one-shot,
test-build-only kernel-to-host control hook exports the selected VMPCK and its
initial counter directly to the authenticated Host OS test backend.  It must:

* be absent from production kernels and production-signed Host OS builds;
* never expose the VMPCK through a general userspace UAPI, command line,
  debugfs, tracepoint, crash dump, or log;
* require an explicitly designated disposable test VM and an armed,
  per-VM host fixture;
* be callable only after existing guest-message users are quiesced; and
* erase all transfer buffers and host copies when the test is torn down.

This deliberately sacrifices confidentiality and future usability of the
selected VMPCK in a disposable test VM.  A Rust feature gate alone is not
sufficient: the Rust caller, Linux export hook and terminal-mode dispatcher,
Host OS receiver and fake, and Petri control path must all be compiled out of
their production artifacts.  This is not an acceptable production
compatibility mechanism for old firmware.

KUnit-only simulated firmware
=============================

The simulator exists to unit-test only the four-message Linux implementation
without an SEV-SNP CPU, PSP, or SNP-capable hypervisor.  It provides an
internal channel and four-message state model; it does not emulate SNP launch,
platform discovery, a secrets page, existing guest messages, or a
userspace-visible SNP device.  It is compiled only by the new KUnit test
option and is never registered as a device.

State model
-----------

Use deterministic in-memory records for:

* caller Underhill/MA guest-context identity, not a process or VMPL identity;
* target context page address and report ID;
* target guest state and migration role;
* current MA binding and linked-guest counts;
* migration-key presence, algorithm, key, and migration data; and
* handoff-secret presence and value.

The simulator is intentionally limited to state required by the four messages.
It must not model ARG commands, page migration, or a complete SNP state
machine.

Request processing
------------------

The simulated transport will:

1. decrypt and authenticate the shared request with a deterministic test
   VMPCK;
2. verify sequence number, request type, version, and payload size;
3. dispatch through a simulator descriptor for the four messages;
4. apply the documented state transition or return the documented status;
5. construct a 16-byte response with the explicit paired response type,
   version 1, and request sequence number plus one; and
6. encrypt and authenticate the response into the shared response page.

``VERIFY_REPORT`` signature cryptography is not reimplemented.  A report
fixture is assigned a deterministic simulator verdict of success,
``BAD_SIGNATURE``, or ``INVALID_KEY``.  This tests Linux framing and status
handling without pretending to validate VCEK cryptography.

Fault injection
---------------

Provide test-only controls for:

* transport error and busy response;
* wrong response type, version, sequence number, or payload length;
* corrupted response authentication tag;
* invalid address, report ID, binding, guest state, and migration role;
* absent or mismatched handoff secret; and
* each ``VERIFY_REPORT`` verdict.

The controls are fields in a per-test simulator context, not global module
state.

Unit-test plan
==============

Wire-layout tests
-----------------

Use ``static_assert()``, ``sizeof()``, and ``offsetof()`` checks for:

* all four request sizes and the common 16-byte response;
* every field offset listed in `Request layouts`_;
* ``SET_MIGRATION_INFO`` control at ``0x88``; and
* ``REBIND`` migration data at ``0x68`` and total size ``0xa8``.

Allowlist and envelope tests
----------------------------

* Exactly request types 32, 34, 36, and 38 at version 1 are accepted.
* Their expected response types are 33, 35, 37, and 39.
* Existing, legacy migration, ARG-only, reserved, and unknown types are
  rejected before transport.
* Version zero, version two, wrong lengths, unknown flags, nonzero reserved
  fields, and null required pointers are rejected before transport.
* The descriptor completeness test fails if a published request constant has
  no descriptor or if an unplanned request is added.

Common secure-transport tests
-----------------------------

For each of the four messages, one success test verifies:

* exact plaintext request bytes received by the simulator;
* request type, response type, and version;
* request and response payload lengths;
* sequence-number advancement;
* a valid authenticated response; and
* the response copied to the caller.

Shared negative tests verify rejection of:

* wrong response type;
* wrong response version;
* wrong response sequence number;
* short and oversized response payloads; and
* a corrupted authentication tag.

A nonzero authenticated firmware ``STATUS`` must reach userspace with ioctl
success.  Outer transport and VMM failures must retain the existing
``exitinfo2`` and negative-return behavior.

Because all callers in Underhill share one VMPCK and sequence counter, issue
new-message operations concurrently from two KUnit call contexts sharing one
``snp_guest_dev`` and verify that the existing global mutex produces unique,
monotonically advancing request sequence numbers.  After an injected
authentication failure disables the VMPCK, a later migration-message request
must fail rather than reuse the key or sequence state.

Test-only terminal-mode tests verify that:

* production builds contain no VMPCK export or terminal-mode transition;
* export fails unless the per-VM host fixture is armed and all existing
  guest-message activity is quiesced;
* export succeeds only once, transfers the selected key, ID, and current
  counter, and zeroes its transfer buffer;
* all four new messages continue using that same crypto context and counter;
* existing report, derived-key, and extended-report ioctls are rejected before
  consuming a sequence number after terminal mode begins; and
* terminal mode cannot be exited or rearmed without destroying the test VM.

``VERIFY_REPORT`` tests
-----------------------

* Current-size VCEK report returns ``SUCCESS``.
* Configured bad signature returns ``BAD_SIGNATURE``.
* Configured nonlocal or VLEK signing key returns ``INVALID_KEY``.
* Any request size other than ``0x4a0`` is rejected before transport.
* The kernel does not mutate or parse report bytes.

``SET_MIGRATION_INFO`` tests
----------------------------

* A valid sending-MA request stores the key, data, algorithm, and sending role
  and sets the simulated in-migration state.
* A valid receiving-MA request does the same for the receiving role.
* Misaligned address, reserved control bits, invalid role, and an algorithm
  other than 3 are rejected before transport.
* Simulator cases cover ``INVALID_ADDRESS``, ``INVALID_GUEST``,
  ``INVALID_GUEST_STATE``, and ``INVALID_PARAM``.
* Report-ID mismatch, missing MA binding, and pending-migration role mismatch
  do not modify target state.

``SET_HANDOFF_SECRET`` tests
----------------------------

* A valid request stores the secret in the target guest context.
* Simulator cases cover invalid address, self-targeting, report-ID mismatch,
  and missing caller-MA linkage.
* Every rejected request leaves the previous secret unchanged.

``REBIND`` tests
----------------

* A valid request relinks the target guest from the old MA to the caller MA,
  updates linked-guest counts, and writes ``NEW_HANDOFF_SECRET`` to the target
  guest context.
* ``MIGRATION_DATA_VALID=0`` preserves migration data.
* ``MIGRATION_DATA_VALID=1`` replaces migration data.
* Reserved low address bits are rejected before transport.
* Simulator cases cover invalid address, self-targeting, report-ID mismatch,
  absent secret, and mismatched secret.
* Every failure is atomic: binding, counts, secret, and migration data remain
  unchanged.
* A second rebind must authenticate with the new target-guest secret, proving
  the adopted secret-destination interpretation.

Sensitive-data lifetime tests
-----------------------------

Use a KUnit cleanup/allocator hook that observes request storage immediately
before release.  Verify zeroization of:

* ``MIGRATION_KEY``;
* ``HANDOFF_SECRET``;
* old and new ``REBIND`` secrets; and
* complete sensitive request buffers.

Cover success, request-validation failure after copy, transport failure,
malformed response, authenticated firmware error status, and response
copy-out failure.

Companion unit tests
--------------------

The OpenVMM ``sev_guest_device`` change needs a mock ioctl executor so its
unit tests do not open ``/dev/sev-guest``.  For each of the four public
methods, verify:

* ioctl number ``0x4``, request type, response type, version, and both lengths;
* byte-for-byte request payload passed to the executor;
* a common response and nonzero authenticated firmware status returned
  without conversion to an ioctl error;
* separate propagation of ioctl failure and outer firmware/VMM error fields;
* no dependency on the TIO envelope or ioctl ``0x3``; and
* identical behavior with and without ``dev_snp_ohcl_tio_support``.

Rust size and offset assertions in ``x86defs`` must use specification
constants, not the Linux or host structure size as the expected value.

The Azure host fake also needs hardware-free unit tests.  Feed it independently
constructed authenticated pages for all four request types and verify exact
payload matching, paired response type, version, response size, sequence
number, status, and zero reserved bytes.  Negative cases cover a wrong VMPCK
ID, bad tag, replayed or skipped sequence, wrong version or length, unexpected
payload bytes, exhausted expectation list, and teardown zeroization.  These
tests exercise only message types 32--39.

MA -> Underhill -> Azure Host OS integration test
==================================================

Purpose and coverage boundary
-----------------------------

The KUnit simulator proves the Linux UAPI, validation, encryption, response
checking, status handling, and four-message state model.  It does not prove
that the MA software uses the UAPI correctly or that Hyper-V and the Azure
Host OS pass the encrypted pages to the firmware boundary.

Add a separate Petri test whose data path is:

::

   Petri test controller
     -> MA test executable in the Underhill partition's VTL2 userspace
     -> support/sev_guest_device typed MA method
     -> /dev/sev-guest in Underhill Linux
     -> production sev-guest encryption and GHCB transport
     -> Azure Hyper-V / Host OS guest-request forwarding
     -> test-only fake SNP firmware backend
     -> authenticated response over the reverse path

The MA test executable must call the same typed ``sev_guest_device`` methods
used by production MA code.  It must not duplicate the ioctl layouts or write
directly to ``/dev/sev-guest``.  The test therefore catches drift among the
kernel UAPI, Rust wire structures, MA call sites, and Host OS transport.
It runs beside the production Underhill userspace and kernel at their normal
VMPL; the test does not create or assume an MA-specific VMPL.

The fake belongs at the lowest software boundary immediately above physical
PSP command submission.  Injecting it before the Host OS has consumed the
GHCB exit, located the request and response pages, and formed the normal
``SNP_GUEST_REQUEST`` operation would bypass the forwarding code this test is
intended to cover.

Host fake firmware backend
--------------------------

Refactor the Azure Host OS SNP guest-request submission point behind a narrow
backend interface.  The production implementation submits the command to the
PSP unchanged.  A test-signed build may divert only the four allowlisted
request types, from one explicitly designated real SNP test VM and its
exported selected VMPCK ID, to an in-memory backend.  Requests from every
other VM delegate to the physical PSP implementation.  A nonmatching request
from the designated VM after terminal mode begins fails the test rather than
rejoining the now-desynchronized PSP path.  There must be no runtime switch
that enables the fake in a production-signed Host OS.

For each real, disposable Underhill/MA guest context, the fake stores:

* the exported selected VMPCK ID and 256-bit VMPCK;
* the last accepted request sequence number;
* the caller and target context identifiers needed by the fixture;
* an ordered list of expected request type, version, length, exact plaintext,
  and plaintext digest;
* the response status or framing fault to return for each expected request;
  and
* a bounded, sanitized receipt list.

For every request, the fake must:

1. receive the same request and response pages that production code would
   submit to the PSP;
2. validate the SNP guest-message header, VMPCK ID, AES-256-GCM
   authentication, sequence number, type, version, and payload length;
3. decrypt the payload only inside the fake firmware backend;
4. compare all payload bytes, including reserved bytes, with the programmed
   fixture;
5. construct the explicit paired response type 33, 35, 37, or 39, version 1,
   and the exact 16-byte response payload containing ``STATUS`` followed by
   12 zero reserved bytes;
6. set the response sequence number to the request sequence number plus one,
   encrypt and authenticate it with the exported selected VMPCK, and place it
   in the response page; and
7. return the outer Host OS result through the normal completion path.

The generic Hyper-V and Host OS forwarding layers must continue treating the
payload as opaque.  Only the test firmware backend may decrypt it.

The fake is a transport oracle, not a second implementation of ARG or live
migration.  KUnit remains responsible for the detailed binding, role, secret,
and atomic state-transition tests.  The host fake accepts an ordered fixture
and returns configured firmware statuses so the integration test stays
limited to the four message contracts.

Sanitized host receipts
-----------------------

The test control plane retrieves one receipt per request containing only:

* test-run identifier and request ordinal;
* caller test-context identifier;
* request and response type, version, payload length, and sequence number;
* an in-memory digest of the expected and received plaintext payloads;
* authentication and exact-payload-match booleans;
* authenticated response ``STATUS``; and
* outer Host OS completion status.

The test compares digests and booleans but logs only operation names, public
framing metadata, status values, and pass/fail results.  VMPCKs,
``MIGRATION_KEY``, ``HANDOFF_SECRET``, ``NEW_HANDOFF_SECRET``, raw migration
data, and full request or response pages must never appear in host, Petri,
Underhill, or MA logs.  The fake erases VMPCKs, expected plaintexts, and
receipts when the test VM is destroyed.

Older-generation SNP execution requirements
-------------------------------------------

The integration test requires real, older-generation SNP hardware and a real
SNP-protected MA VM.  The physical PSP performs launch and supplies the
secrets page and all four VMPCKs.  Underhill uses production SNP discovery,
private/shared page transitions, ``/dev/sev-guest``, message encryption, GHCB,
and Hyper-V forwarding.

Only firmware handling for the four new request/response pairs is simulated.
The Host OS test route must match all of:

* the explicitly designated disposable MA VM;
* request type 32, 34, 36, or 38;
* message version 1; and
* the selected VMPCK ID exported for that test.

Before terminal mode, existing report, derived-key, extended-report, TIO, and
platform operations follow the unmodified production path to the physical
PSP.  After terminal mode, matching requests go to the fake and the test
kernel rejects existing guest-message ioctls.  An unexpected message from the
designated VM or interception of any other message type fails the test
immediately.

The guest and fake initialize their message counters from the
one-shot export and advance them by the normal request/response rules.  The
physical PSP's counter stops at the value exported before terminal mode.  The
selected VMPCK must not be used again with the PSP, because its key has been
disclosed to the host and its guest-side counter no longer matches the PSP.
Destroying the test VM is the only cleanup.

This lane is hardware-backed but independent of firmware support for message
types 32--39.  It must be called an ``older-hardware message-simulation`` test,
not a hardware-free or synthetic-SNP test.

Petri test flow
---------------

Add a Hyper-V Petri capability layered on the existing ``[snp]`` hardware
configuration for selective migration-message simulation.  The exact name is
private test infrastructure rather than UAPI, but CI must distinguish it from
a future lane whose physical firmware implements types 32--39.

The test performs these steps:

1. On older-generation SNP hardware, launch a real SNP-protected,
   MA-dedicated OpenHCL VM.  Run the MA test process in the same Underhill
   partition and VMPL as its Linux kernel, with no unrelated
   ``/dev/sev-guest`` consumers.  Assert that Underhill reports VMPL0 and that
   ``sev-guest`` selected VMPCK0.  Issue one existing report request and
   verify that it completes through the physical PSP before simulation is
   armed.
2. Through the authenticated host test-control channel, arm a unique per-VM
   fixture, quiesce existing guest-message use, and invoke the one-shot
   kernel-to-host hook to transfer the currently selected real VMPCK, its ID,
   and its current sequence state directly to the fake.  Provision the
   expected request list and configured responses, then enter terminal mode.
3. Wait for the VTL2 agent with ``wait_for_vtl2_agent()``.  Copy the
   ``ma_guest_message_test`` artifact and a mode-0600 binary field-value
   fixture into VTL2, not VTL0.  Do not pass keys or secrets in command-line
   arguments or environment variables.
4. Run the test executable.  It opens ``/dev/sev-guest`` through
   ``SevGuestDevice`` and calls one production typed method for each of
   ``VERIFY_REPORT``, ``SET_MIGRATION_INFO``, ``SET_HANDOFF_SECRET``, and
   ``REBIND``.
5. Have the executable return a machine-readable result containing only the
   operation, ioctl result, outer error fields, and authenticated firmware
   status.
6. Fetch the fake-backend receipts and require a one-to-one, ordered match
   with the four MA observations.  Every receipt must identify the same
   configured Underhill/MA guest context and a target context distinct from
   the caller where the message contains ``GCTX_PADDR``.
7. Ask the host fake to assert that no expected request remains, no unexpected
   request arrived, and no nonmigration request was intercepted.  Erase the
   VTL2 fixture and destroy the VM without returning the disclosed VMPCK to
   service.

Serialize access to the selected VMPCK for the duration of the test.  Do not
hard-code the first sequence number: require each response to be request plus
one and consecutive requests to advance by two, starting from the sequence
state exported from that Underhill/MA guest context.

Success vectors
---------------

Use deterministic, non-production fixtures with distinct byte patterns so
field swaps and truncation are detectable.

Construct the host's expected plaintext as independent golden byte arrays at
the offsets in `Request layouts`_.  Do not obtain those bytes by serializing
the Rust request structure under test; doing so would allow the MA and host
expectation to share the same layout bug.  Pass field values separately to the
MA test executable, let the production Rust methods serialize them, and
compare the result at the host fake.

.. list-table::
   :header-rows: 1
   :widths: 22 38 40

   * - Operation
     - MA-side assertion
     - Host receipt assertion
   * - ``VERIFY_REPORT``
     - A ``0x4a0``-byte report produces authenticated ``SUCCESS``.
     - Type 32/version 1/length ``0x4a0`` arrived unchanged and type 33,
       length ``0x10`` was returned.
   * - ``SET_MIGRATION_INFO``
     - The method preserves firmware ``STATUS`` and outer errors separately.
     - Type 34/version 1/length ``0x90`` arrived with control at ``0x88`` and
       type 35 was returned.
   * - ``SET_HANDOFF_SECRET``
     - The method returns the common authenticated response without exposing
       the secret in output.
     - Type 36/version 1/length ``0x48`` arrived unchanged and type 37 was
       returned.
   * - ``REBIND``
     - The main integration fixture sets ``MIGRATION_DATA_VALID`` and returns
       the configured status; KUnit covers both flag values.
     - Type 38/version 1/length ``0xa8`` arrived with bit 11 encoded correctly
       and type 39 was returned.

Run a second four-message pass with a nonzero authenticated firmware status
for every operation.  The ioctl must succeed while the exact status reaches
the MA.  This catches wrappers that collapse firmware status into an OS error
or discard it.

Focused integration faults
--------------------------

KUnit provides the exhaustive malformed-response matrix.  Keep the
cross-machine fault set small and focused on boundaries that KUnit cannot
exercise:

* one corrupted response tag must be rejected by Underhill and reported to
  the MA as an authentication/framing error;
* one wrong response type must be rejected before a response is returned to
  the MA;
* one Host OS outer failure must reach ``exitinfo2`` and a negative ioctl
  result without a fake firmware receipt claiming success; and
* one expected-payload mismatch must make the host fake fail closed and make
  the Petri test report only the observed framing metadata.

Run faults that invalidate the selected VMPCK, including a corrupted tag, in
fresh disposable VMs so one intentional failure cannot mask a later
assertion.  No real-PSP guest request is permitted after such a fault.

Coverage tiers
--------------

.. list-table::
   :header-rows: 1
   :widths: 24 16 18 18 24

   * - Test
     - Physical SNP needed
     - Types 32--39 in firmware
     - Azure Host OS covered
     - What it proves
   * - Kernel KUnit simulator
     - No
     - No
     - No
     - UAPI, validators, crypto/framing, statuses, state changes, cleanup
   * - Azure older-hardware message simulation
     - Yes
     - No
     - Yes
     - MA/Rust ABI, Underhill driver, GHCB forwarding, Host OS page handling,
       and authenticated request/response bytes
   * - Azure new-firmware smoke test
     - Yes
     - Yes
     - Yes
     - Real PSP policy, VCEK verification, protected guest contexts, RMP
       behavior, and launch/binding lifecycle

The older-hardware integration test is the required per-change transport gate
for these four messages.  A small new-firmware smoke test remains necessary
before release because the fake cannot validate PSP policy for the new
messages or their protected firmware-state transitions.

Files changed by the implementation
===================================

.. list-table::
   :header-rows: 1
   :widths: 34 36 30

   * - File
     - Planned change
     - Trace to new messages
   * - ``arch/x86/include/asm/sev.h``
     - Add explicit internal request/response encodings 32--39 without
       exposing encodings 151 and above.
     - All four messages require the encrypted header's ``msg_type`` values.
   * - ``include/uapi/linux/sev-guest.h``
     - Add typed wire payloads, sizes, masks, request constants, common
       response, ioctl envelope, and ``SNP_GUEST_MSG`` at number ``0x4``.
     - This is the userspace entry point and byte contract for all four
       messages; ``0x4`` avoids OpenHCL's downstream TIO allocation at
       ``0x3``.
   * - ``drivers/virt/coco/sev-guest/sev-guest.c``
     - Add descriptor lookup, validators, generic ioctl dispatch, exact
       response checking, sensitive cleanup, transport injection, and the
       test-only terminal-mode dispatch guard.
     - All four messages must reach the existing encrypted request engine
       safely and extensibly.
   * - ``drivers/virt/coco/sev-guest/sev-guest.h`` (new)
     - Hold private descriptors, transport operations, terminal test state,
       and narrowly scoped test hooks.
     - The common machinery avoids four duplicated implementations and permits
       the four-message simulator.
   * - ``drivers/virt/coco/sev-guest/sev-guest-test.c`` (new)
     - Implement the KUnit-only simulator and all layout, dispatch, transport,
       status, state-transition, and zeroization tests.
     - Provides hardware-independent coverage for each of the four messages.
   * - ``drivers/virt/coco/sev-guest/sev-guest-integration-test.c`` (new)
     - Quiesce existing requests, perform the one-shot transfer of the selected
       VMPCK and counter, and irreversibly restrict the device to the four new
       descriptors until VM teardown.
     - Enables old-firmware testing with one key while preventing a
       desynchronized request from returning to the physical PSP.
   * - ``drivers/virt/coco/sev-guest/Kconfig``
     - Add ``SEV_GUEST_MIGRATION_KUNIT_TEST``, dependent on
       ``SEV_GUEST=y`` and KUnit, and
       ``SEV_GUEST_MIGRATION_INTEGRATION_TEST`` for test kernels only.
     - Separately gates the internal unit simulator and the real-SNP
       VMPCK-export/terminal-mode integration hook.
   * - ``drivers/virt/coco/sev-guest/Makefile``
     - Build each test object only for its corresponding test option.
     - Keeps both simulation and VMPCK export code out of production builds.
   * - ``Documentation/virt/coco/sev-guest.rst``
     - Document the new ioctl, payloads, status semantics, caller assumptions,
       Azure host prerequisites, unsupported message types, and the strict
       test-only boundary around selected-VMPCK export.
     - Userspace needs an authoritative contract for issuing all four
       messages.

No update is needed in ``include/uapi/linux/psp-sev.h``: all statuses used by
the four messages already exist, including ``BAD_SIGNATURE``,
``INVALID_ADDRESS``, ``INVALID_GUEST``, ``INVALID_PARAM``,
``INVALID_GUEST_STATE``, and ``INVALID_KEY``.

Companion OpenVMM files
-----------------------

These changes are required in the OpenVMM repository used to build Underhill
and its Petri tests:

.. list-table::
   :header-rows: 1
   :widths: 36 34 30

   * - File
     - Planned change
     - Trace to new messages
   * - ``vm/x86/x86defs/src/snp.rs``
     - Add the four Rust request types, common response, message IDs 32--39,
       masks, constants, and compile-time size and offset assertions.
     - Supplies one shared Rust wire definition for the MA wrapper and test
       fixtures.
   * - ``support/sev_guest_device/src/lib.rs``
     - Add the ``0x4`` ioctl envelope, a private allowlisted typed helper, four
       public MA methods, errors that preserve ioctl, outer, and authenticated
       firmware results, and mock-executor unit tests.
     - This is the MA-to-Underhill entry point for all four messages.
   * - ``vmm_tests/ma_guest_message_test/Cargo.toml`` and
       ``vmm_tests/ma_guest_message_test/src/main.rs`` (new)
     - Build a statically linked x86-64 test executable that runs in the
       Underhill partition's VTL2 userspace, invokes the four production
       ``sev_guest_device`` methods, and emits sanitized machine-readable
       results.
     - Drives the actual MA client surface instead of reproducing the ioctl.
   * - ``vmm_tests/petri_artifacts_vmm_test/src/lib.rs``
     - Declare the Linux x86-64 MA guest-message test artifact.
     - Lets Petri place the MA-side test executable in Underhill.
   * - ``vmm_tests/petri_artifact_resolver_openvmm_known_paths/src/lib.rs``
     - Resolve and, when necessary, build the MA test artifact for the VTL2
       target.
     - Connects the new test executable to the Petri test.
   * - ``vmm_tests/vmm_tests/tests/tests/x86_64.rs``
     - Register the new x86-64 test module.
     - Makes the four-message test part of the existing OpenHCL test suite.
   * - ``vmm_tests/vmm_tests/tests/tests/x86_64/ma_guest_messages.rs`` (new)
     - Launch the older-hardware SNP configuration, arm selective host
       interception, run the VTL2 executable, retrieve receipts, and compare
       all four request/response pairs.
     - Proves each message crosses the MA, Underhill, and Host OS boundaries.
   * - ``petri/src/vm/hyperv/mod.rs`` and/or
       ``petri/src/vm/hyperv/vm.rs``
     - Expose the minimum test-only capability and control-channel methods
       needed to arm the fake, authorize the one-shot selected-VMPCK transfer
       and terminal transition, and retrieve receipts.
     - Connects Petri to the Azure Host OS fake without changing message data.

The exact workspace/build metadata generated when adding the new Rust package
must be updated using OpenVMM's normal package tooling.  The typed helper must
compile with and without ``dev_snp_ohcl_tio_support``.  It must never reuse
ioctl ``0x3`` and must not use ``Debug`` tracing for any of the four request
payloads.

Feature-gate all Rust code that arms simulation, authorizes VMPCK export, or
enters terminal mode, and exclude that feature from every production OpenHCL
artifact.  Do not gate the four production wire types or typed MA methods:
those are the implementation intended for firmware that supports the new
messages.  Equivalent compile-time gates are still required in Linux and the
Host OS; removing only the Rust caller would leave a dormant key-export
mechanism in production.

No change is expected in
``openhcl/virt_mshv_vtl/src/processor/snp/mod.rs``.  That code virtualizes SNP
behavior for lower VTLs; an MA process sharing the Underhill partition and
VMPL with its kernel issues ``/dev/sev-guest`` directly to that kernel, which
exits to Hyper-V.  Changing the lower-VTL processor path would test the wrong
boundary.

Azure Host OS files
-------------------

The Azure Host OS source tree is not part of this checkout, so this document
does not invent source paths.  Before implementation, map the following
required changes to the actual files that own these responsibilities and add
those paths to the host change list:

.. list-table::
   :header-rows: 1
   :widths: 34 36 30

   * - Host responsibility
     - Planned change
     - Trace to new messages
   * - SNP guest-request to PSP submission
     - Add a per-VM/type/version/VMPCK selector that diverts only the four test
       requests and delegates every nonmatch to the unchanged PSP backend.
     - Provides the only acceptable selective interception point for types 32,
       34, 36, and 38.
   * - Test-only fake SNP firmware backend
     - Add authenticated decoding, exact ordered fixtures, response creation,
       fault injection, receipt collection, secret erasure, and backend unit
       tests.
     - Returns paired types 33, 35, 37, and 39 without requiring those types
       in the older physical firmware.
   * - Selected-VMPCK transfer receiver
     - Accept the active VMPCK and current counter directly from the quiesced,
       armed disposable test VM, keep them in sensitive memory, and erase them
       at teardown.
     - Lets the fake authenticate only the four new message pairs without
       introducing a second key.
   * - Host test-control RPC and policy
     - Provision a per-VM fixture, retrieve sanitized receipts, tear down
       state, and gate the feature to test-signed builds.
     - Allows Petri to prove exactly what the host received and returned.
   * - Host build and integration-test manifests
     - Build the fake only in the test flavor and schedule the Petri test on a
       real, older-generation SNP Azure Host OS lane.
     - Prevents test firmware from entering production and makes all four
       messages a required gate.

Host requirements and boundary
==============================

Production forwarding audit
---------------------------

The Underhill guest-side transport in ``arch/x86/coco/sev/core.c`` already
emits ``SVM_VMGEXIT_GUEST_REQUEST`` and needs no type-specific change.
``arch/x86/kvm/svm/sev.c`` is not part of the Azure deployment path and must
not be used as evidence that Azure forwarding is complete.

Audit the actual Hyper-V and Azure Host OS request path before declaring that
no production host change is needed.  The expected design forwards the
standard encrypted request page opaquely, in which case types 32, 34, 36, and
38 require no semantic host handling.  The audit must verify that the path:

* does not reject these four request types or versions;
* accepts their request lengths, including the ``0x4a0``-byte
  ``VERIFY_REPORT`` payload, within the standard one-page message;
* preserves the request and response pages and outer error values unchanged;
* submits the standard ``SNP_GUEST_REQUEST`` command rather than treating
  these messages as ARG host commands; and
* does not inspect migration keys, handoff secrets, or migration data.

If the Host OS has a message-type allowlist, extend it only with request types
32, 34, 36, and 38 and their expected response metadata.  Do not add four
host-side payload parsers.  Payload parsing is firmware-owned in production
and exists in the host fake only for testing.

New-firmware production prerequisites
-------------------------------------

The Azure Hyper-V, Host OS, and migration orchestration stack must still:

* detect ``ARGMigration`` through platform feature information;
* enable the corresponding ARG feature during ``SNP_INIT_EX``;
* launch and authenticate ARG when the platform requires it;
* launch the Underhill/MA partition as a dedicated SNP guest context and ASID,
  with the MA context itself not bound to another MA;
* create target guest contexts;
* launch target workload guests with ``SNP_LAUNCH_START_EX``, ``MA_EN=1``,
  and the Underhill/MA context in ``MA_GCTX_PADDR``;
* obtain reports for the Underhill/MA and target guest contexts;
* provide each target ``GCTX_PADDR``, report, and orchestration data to MA
  software;
* establish the migration state expected by ``SET_MIGRATION_INFO``; and
* prevent old Underhill/MA-context decommission until all target guests have
  been rebound.

These are host lifecycle and orchestration requirements, not additional
guest-message UAPI.  The Linux patch can be unit-tested with KUnit and the
cross-repository transport can be tested with the Azure fake before that
lifecycle is complete.  Production execution with new firmware still requires
the separate Azure host launch, ARG, context, and MA-binding work.

Providing ``GCTX_PADDR``
------------------------

``GCTX_PADDR`` is an untrusted locator, not a secret or proof of guest
identity.  Azure migration orchestration must deliver it to the MA through its
existing authenticated Host OS-to-MA control channel.  The MA supplies it in
the typed request along with ``REPORT_ID``.  Firmware, not Linux, establishes
trust by checking that the address names a valid context, the report ID
matches, and the caller MA is linked to the target guest.  This patch set
therefore does not add a kernel transport specifically for distributing
context addresses.  That control channel terminates in the Underhill/MA
partition and must not be relayed to a target workload.

Feature negotiation
-------------------

The four messages have no independent per-message version negotiation in
revision 0.52.  Host-side ``ARGMigration`` capability and ABI selection gate
their use, while the guest ioctl accepts only the explicit version 1
descriptors.  A new guest feature-discovery ioctl would extend scope beyond
these messages and is not added.  The older-hardware test selector intercepts
the four message types only after explicit test setup; it must not alter
physical feature discovery or report simulated support to production MA
software as a real firmware capability.

Implementation order
====================

1. Confirm the four documented layout interpretations and the dedicated
   Underhill/MA guest-context launch contract, reserve ioctl ``0x4`` in the
   exact OpenHCL kernel branch, and record the Azure Host OS source paths that
   own guest-request submission.
2. Land the internal encodings and fixed-width UAPI structures with all layout
   assertions.
3. Add the descriptor table, validators, generic ioctl, exact response
   contract, and sensitive cleanup using the existing encrypted request
   engine.
4. Introduce the per-device transport operation without changing production
   GHCB behavior.
5. Add the simulator and KUnit tests, then exercise every descriptor,
   semantic transition, malformed response, and cleanup path.
6. Update ``sev-guest.rst`` after the tested UAPI names and layouts are final.
7. Add the matching Rust wire types and four typed
   ``support/sev_guest_device`` methods; test both TIO feature configurations.
8. Add the test-only selected-VMPCK export and terminal-mode hook, plus the
   Azure Host OS selective PSP-submission backend.
9. Add the in-partition VTL2 MA test executable, artifact plumbing, and Petri
   older-hardware SNP test; compare all four MA results with sanitized host
   receipts and prove all nonmatching messages remained on the PSP path.
10. Run the focused integration faults, then perform a four-message smoke test
    with Azure firmware that implements types 32--39 before release.

Completion criteria
===================

The message patch set is complete when:

* only the four planned request types are reachable through the new ioctl;
* ``ACTIVATE``, ``SWITCH``, and all other ARG or legacy migration messages
  remain unreachable through it;
* ioctl ``0x4`` is collision-free in the upstream and OpenHCL UAPIs, while
  downstream TIO keeps ``0x3``;
* the host launches one dedicated Underhill/MA guest context and ASID, all
  target workloads use distinct guest contexts, and no implementation assumes
  a separate MA VMPL;
* the target OpenHCL configuration and Petri test verify that VTL2/Underhill
  runs at VMPL0 and that the default guest-message key is VMPCK0;
* workload-facing components cannot access the Underhill device, MA control
  channel, migration keys, or handoff secrets;
* all version 1 wire sizes and offsets are compile-time checked in C and Rust;
* each message succeeds through both the production framing code and simulated
  transport;
* every documented status and relevant malformed-response path is covered;
* migration keys and handoff secrets are erased on every completion path;
* existing report, derived-key, and extended-report behavior remains
  unchanged;
* the KUnit suite passes on an x86 kernel without SNP hardware;
* concurrent migration-message calls share the VMPCK safely, and a disabled
  VMPCK cannot be reused by a later call;
* the OpenVMM wrapper builds with and without
  ``dev_snp_ohcl_tio_support``;
* the older-hardware Azure test observes exactly four matching success
  request/response pairs, preserves a nonzero firmware status for every
  operation, and passes the focused fault cases;
* only types 32, 34, 36, and 38 from the designated VM and exported VMPCK are
  intercepted; the fake never handles an existing message type;
* existing messages complete before terminal mode, none can execute
  afterward, and the disclosed VMPCK is discarded with the disposable VM;
* the fake backend is absent from production-signed builds and no test logs or
  receipts expose migration keys, handoff secrets, VMPCKs, or raw payloads;
* the four operations pass an Azure smoke test with firmware that implements
  types 32--39 before release;
  and
* the four specification interpretations above are confirmed before declaring
  the UAPI stable.
