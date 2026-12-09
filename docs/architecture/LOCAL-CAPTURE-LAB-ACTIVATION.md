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
