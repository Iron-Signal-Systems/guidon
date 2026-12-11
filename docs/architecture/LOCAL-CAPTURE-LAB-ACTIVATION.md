# Controlled local capture activation — development lab only

DC16 native signed-policy probe passed 2026-12-09: identical administrator
and gMSA plan, valid pinned Ed25519 signature, zero operation and destination
claims, zero inconsistent state. No native capture was performed.

The separate GuidonLocalCaptureLab demand-start service is registered by
install-lab-capture with the same explicit host-local worker, target GUID,
minimum and gMSA inputs as the plan probe, plus approve-operation,
approve-policy-sha256 and approve-authority-pin. Registration never starts
the service and cannot overwrite an existing service. The existing plan
probe remains read-only and cannot select execution via its flags.

Registration/start is a deliberate local administrator lab approval of that
specific staged policy, not a production signed Job or independent Recovery
Authority approval. Do not register or start until the operator has explicitly
reviewed the development-only activation scope, verified protected executable
and service ACLs, coordinated all native backup users and confirmed the fresh
dedicated destination and untouched independent safety fallback.

Service startup re-verifies identity, exact policy, pin, scope, freshness,
ownership, state and unused operation, then durably claims operation/disk.
It repeats scope and ownership checks before native intent/start. No retry,
claim release, deletion, retention, restore or arbitrary command interface.
Catalog evidence is explicitly integrity-unverified. A failure after claim
requires reconciliation, never automatic retry or reinitialization.
Progress events contain no raw wbadmin output. Start evidence is attempted
before progress logging; native output draining is separate from the
telemetry emission lock. Event log calls remain synchronous and are not
a hard real-time guarantee; the OS can interrupt the process.
No exclusive OS-wide WSB lock is established. No production release
or forest recovery certification. Native execution and crash tests remain.

DC16 first registration attempt was refused by SCM because the installer
still used the existing plan probe name. The event writer also retained
that probe source. Registration, display name, command verb, dispatcher,
handler and event source now derive from one mode-specific definition.
The original probe remains installed. Failed registration did not run
capture or consume its operation. Native registration retest required.

## Native execution acceptance — DC16, 2026-12-10

Operator-supplied native evidence confirms successful registration of the
separate demand-start managed service and successful one-use capture on
Windows Server 2016 with the existing gMSA. The source service binary
was built from the corrected service-identity commit above. Windows CI
run 48428962603 succeeded.

- Capture started 12:11:06.930397Z, native exit 12:13:58.3839498Z;
  native PID 2160, exit 0; catalog evidence observed 12:14:01.9301295Z.
- Service stopped with Win32 and service-specific exit codes zero.
- WSB version 12/10/2026-12:11, VssCopyBackup; recovery types Volumes,
  SystemState, Applications, Files, BareMetalRecovery.
- Exact two-volume signed-plan coverage, no missing or unexpected volumes.
- H: observed free capacity decreased from 499.72 to 480.16 GiB.
- Final result catalog_scope_matches_integrity_unverified.

This passes first native execution and catalog-scope acceptance only.
The result event reports successful state writes, but independent registry
readback/reconciliation, physical artifact integrity, independent custody,
replay and crash acceptance and isolated recovery remain outstanding.
The existing G: safety backup was not targeted by the capture; its ongoing
integrity has not been independently rechecked. Do not restart the capture
service, release the claims, expire this backup, or rebuild the source DC
based solely on this milestone.

Independent administrative readback confirmed identical operation and disk
records, ordered reserved/intent/start/exit stages with native PID 2160 and
exit zero, persistent catalog evidence and a matching independent WSB
catalog read. This does not establish power-loss durability or gMSA startup
reconciliation. The operation is consumed; the policy lifetime need not be
extended for read-only integrity work. Preserve both backup disks.
