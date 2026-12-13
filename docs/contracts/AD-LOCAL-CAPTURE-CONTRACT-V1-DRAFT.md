# Dedicated local AD capture contract v1 — engineering draft

## Purpose and limits

Phase 4 protects Active Directory and its directory services, not a full
Windows installation. The local profile is independent of the future
Repository/Journal backend. The December 11 Windows restore booted and its
core services started; full directory recovery acceptance was not established.
It remains parked. This contract does not claim Microsoft support for direct
NTDS restoration into a clean installation or a different OS version.

The new read-only command is `guidon-ad.exe ad-capture-contract`.
It consolidates the selected writer/file preview and native service inventory
once each, binds them to the same observed local DC identity and OS build,
and reports explicit gates. These observations are non-atomic.
The optional `-target X: -minimum-free-gib 64` performs preliminary checks
only on an explicitly supplied dedicated fresh fixed NTFS GPT destination.
The operator chooses the drive and capacity. Without flags no destination
is inspected. Existing backup disks must not be repurposed. No writes,
reservation, VSS preparation, credential export or recovery are performed.

## Capture operation boundary

A future protected operation must bind a reviewed immutable AD-specific
profile and stable canonical scope, exact source and destination identities,
worker SID, UUIDv7 operation, expiry, nonce, authority pin and independently
verified signature. The existing Windows full-system capture policy cannot
authorize an AD-specific capture. Discovery evidence digests are not that
stable scope or a signature. Freshness and live scope must be revalidated
before a protected operation, with permanent operation/destination claims
and reconciliation. No generic shell, command line or registry export
interface is exposed.

The recovery worker must retain the existing authorized gMSA boundary.
A protected VSS operation must use reviewed backup semantics and coordinated
writer status, capture from the shadow copy, preserve all required
metadata and documented restore material, and never imply consistency from
a live preview. Unsupported source, exclusion, alternate source, reparse or
restore cases must fail closed. Required DNS, security and registry state
must be defined and protected, not inferred from directory counts or SCM
status. AD CS, DHCP and NPS remain separate role-aware profiles.

The recovery set must be encrypted with independently recoverable keys,
integrity verified and durably published; confidential directory material
must not appear in logs or diagnostics. Independent Recovery Authority
and isolated supported first-DC recovery remain necessary, with original
domain identity, SYSVOL, DNS, LDAP, Kerberos, GC and FSMO acceptance.

## Acceptance

The current executable emits `capture_execution_blocked` unconditionally,
even if all observational checks are clean. Unit tests cover identity
mismatch, explicit incomplete states and deduplicated source identities.
The optional storage probe rejects observed source-disk overlap, inadequate
capacity, existing backup content and invalid destination disk layout.
It is not complete boot/system/source safety or exclusive ownership proof.

Before further native execution work, run one consolidated read-only
acceptance on the live lab DC. Evaluate blockers rather than require a
clean candidate. Do not deploy a protected worker or initiate another
backup until the actual runtime observations have been reviewed.

## Draft standalone signed artifact verification

The AD-only operation is `ad_directory_services_copy`. The initial draft
request schema is `guidon.local_ad_capture_job`, version 1, with distinct
UUIDv7 job and operation identifiers, a 256-bit nonce encoded as lower-case
hex, immutable profile and canonical-scope digest references, canonical
host/domain/worker identities, destination drive/volume/GPT disk identity,
minimum capacity and an explicit UTC lifetime of at most 24 hours.
The profile identifier is `local_ad_capture_v1_draft`; its digest and the
scope digest are not yet verified against approved content.

The separate `guidon.local_ad_capture_approval` v1 binds the exact request
bytes by SHA-256, job ID and operation, requires an authorized decision,
and has a maximum 15-minute lifetime wholly within the request lifetime.
Detached Ed25519 envelopes use purpose separation:

- GUIDON:LOCAL-AD-CAPTURE-JOB:V1
- GUIDON:LOCAL-AD-CAPTURE-APPROVAL:V1

The existing signature statement format and strict flat JSON parser are
reused. Distinct public keys and matching supplied pins are required.
Verification returns only signature evidence; authorization remains
not_established, replay not_checked, capture not_performed. The test-only
keys are ephemeral. No CLI issuer, trust installation, persisted plaintext
job, service activation, or executable capture path is added. This is a
standalone engineering draft, not a replacement for the remote Job v1
and authorization/MFA contracts. The 15-minute approval limit and 24-hour
request limit are proposed initial lab bounds, not approved product policy.

Next implement the stable reviewed scope, actual independent trust
provisioning, required human/MFA assertion validation, native gMSA token
binding, durable job/nonce/operation/destination replay claims, and
revalidation before any snapshot side effect. A successful signature check
cannot substitute for these requirements or for source/destination safety.

## Stable draft scope projection

The consolidated contract now reports a SHA-256 candidate for a versioned
scope projection. It binds local DC/domain identity and build, selected
writer class/component metadata, declared file sets, dependencies, exclusions,
resolved roots, configured paths, observed mounts, junction relationships,
DNS settings, service role presence, registry-key observations, and optional
destination/disk layout. Unordered writer declaration lists are sorted;
exact path spelling and DNS forwarder order are retained. Volatile VSS
instance IDs, live file inventory, timestamps, free space, runtime SCM state
and diagnostic text are intentionally not included. They still require
separate current checks. A changed path, declaration or destination requires
a different digest. This is not a complete scope of all recovery material.

The internal binding helper compares the job with this projection, a
supplied reviewed-profile digest and supplied gMSA identity observation.
It does not itself acquire a native token, establish profile approval,
verify signatures, perform replay claims, or enable execution. No
production consumer may treat a match as authorization. The projection
without an explicit destination is observational only. Exact canonical
capture scope, all unresolved boundaries, DNS/security coverage, required
MFA and independently provisioned trust must still be resolved before
protected execution. No legacy Windows backup path is changed.

## Protected AD trust and permanent replay records

The AD profile has its own HKLM 64-bit LocalADCapture/Trust and
LocalADCapture/State registry namespaces beneath the Guidon product key.
The internal trust reader requires exact protected Administrators-owned
ACLs, raw 32-byte JobPublicKey and ApprovalPublicKey values, and corresponding
71-byte JobKeyPin and ApprovalKeyPin binary SHA-256 strings. Distinct keys
and matching pins are mandatory. No legacy fallback or trust provisioning
command is added.

Five pre-provisioned protected state parents (Operations, Jobs, Approvals,
Nonces, Destinations) hold create-once nonvolatile keys. All five keys for
one operation contain identical canonical identifier/digest records; nonce
claims use SHA-256 of the canonical nonce text. No complete plaintext job,
approval or nonce is stored. Each creation uses the existing native
RegCreateKeyExW/RegSetValueExW/RegFlushKey helper. Failure retains all prior
claims; the code never overwrites or deletes an existing key. Readback
requires all five matching exact records, and any orphan or mismatch holds
the state. A complete claim is consumed, never restart permission.

This slice adds internal primitives only, with synthetic fault-injection
tests for interrupted prefixes and mismatched records. No service or CLI
can call them. Actual administrator provisioning, native token checks,
authority/MFA validation and live scope matching are still required.
Registry enumeration is bounded and non-atomic. Parent ACLs are checked,
but independent child ACL/reconciliation review and serialization remain
necessary. AD claims alone cannot prevent legacy full-system capture,
external backup products or storage administrators from accessing a disk.
A shared ownership boundary and cross-profile conflict validation must be
established before native capture. No claims have been created on DC16.

## Worker-side admission observation

The internal AD worker admission routine consumes exact request and approval
artifacts in memory, independently observes the native gMSA service token,
loads both pinned AD authority keys from protected registry state and
requires a protected ReviewedProfileSHA256 value (71-byte binary digest).
It checks both signatures, the live scope projection and worker binding,
scope/service blockers, the legacy operation and disk claim inventory,
current Windows Server Backup ownership, and the reconciled AD five-key
claim inventory. Trust/profile identity and signatures/lifetimes are
rechecked after discovery. No signed artifacts are written to disk or
registry. The result explicitly remains authorization not_established,
ownership no_conflict_observed_not_exclusive, capture not_performed.

Both namespaces must be provisioned and readable for this coexistence lab
profile. Absence of legacy state does not imply safety. Standalone fresh
installation policy, actual provisioning, authenticated artifact ingress,
human/MFA validation, shared exclusive execution ownership, child ACL
review, complete source/storage safety and capture lifecycle are still
required. This is read-only conflict detection, not mutual exclusion;
there is a check-to-use race until shared serialization is implemented.
No worker CLI or service entrypoint invokes the routine. The legacy
capture path is unchanged.

## Cooperative host capture serialization

A single fixed Global Windows named mutex is now acquired by the updated
legacy lab capture entry point before policy observation and held through
reservation, native process completion and catalog recording. The AD
read-only admission routine acquires the same mutex during its checks.
CreateMutexExW, native owner/DACL validation, zero-wait acquisition,
same-OS-thread release and explicit refusal of an observed abandoned
mutex are used. A missing or expired mutex object is not crash-history
proof; permanent state remains necessary. The mutex is a cooperative
boundary for updated Guidon binaries running under the same worker SID.
Different worker SID ownership or ACL mismatch fails closed. It does not
exclude old binaries, external backup software or administrators.

Before legacy reservation the updated legacy path also reconciles all
present AD claim records and refuses any conflicting disk or operation.
A wholly absent AD state root is accepted for a legacy-only installation;
a present incomplete or inaccessible namespace is held. The AD admission
routine still requires both namespaces. No AD reservation or execution
path has been enabled. Admission releases the mutex on return, so a future
execution integration must hold ownership continuously from authorization
revalidation through capture and cleanup, not reuse the observation as a
lease. Native tests exercise a unique local test mutex under the CI token,
not Global service-account behavior. Deploying older legacy executables
alongside the new profile is not safe coordination; update or disable them
before protected AD capture. No current lab services are changed.

## Native AD VSS requester — initial lifecycle

An internal, single-use Windows amd64 requester now initializes COM and
VSS, selects component-mode VSS_CTX_BACKUP with VSS_BT_COPY, gathers
detailed metadata in the same requester, derives explicit component
selection, checks source-volume support, starts and populates a snapshot
set, and provides ordered PrepareForBackup and DoSnapshotSet methods.
Native GUID by-value arguments use indirect storage on x64. Slots are
derived from the Windows SDK vsbackup.h. Copy-schema support is required
for every selected writer: Microsoft documents fallback to full backup
for writers without VSS_BS_COPY, so the draft refuses rather than silently
accepts that behavior. Native schema observations on DC16 still need review.

This is an internal implementation only, not wired to a CLI/service or
authorization consumer. No snapshot method is currently invoked. A future
caller must bind the same-session metadata to reviewed scope, hold
continuous exclusive ownership, persist set/volume/snapshot IDs, confirm
writer state, obtain snapshot device mappings, and read protected files and
metadata from the actual shadow copies. AbortBackup and requester release
are available for incomplete sessions; explicit owned-snapshot deletion,
async cancellation reconciliation, writer status and BackupComplete are
not yet implemented. The current session cannot report backup success.
Native COM calls can block beyond requested wait time; timeout does not
prove that a snapshot was not created. No current code may treat release
as cleanup proof.

References:
- https://learn.microsoft.com/windows/win32/vss/simple-shadow-copy-creation-for-backup
- https://learn.microsoft.com/windows/win32/api/vss/ne-vss-vss_backup_type
- https://learn.microsoft.com/windows/win32/vss/determining-writer-status

## Writer status, device mapping and owned snapshot deletion

The internal requester now gathers and frees writer status after
PrepareForBackup and DoSnapshotSet. It requires the same selected writer
class and instance IDs, no writer HRESULT failure, and appropriate phase
states. The first draft accepts stable/waiting-for-freeze after prepare,
stable/waiting-for-backup-complete after snapshot. Missing or duplicate
status blocks continuation; native state behavior needs lab acceptance.

GetSnapshotProperties uses a checked amd64 SDK structure and the native
VssFreeSnapshotProperties routine. Each mapping must match the exact
requester-created set and snapshot ID, original volume, expected member
count and created state. The initial implementation accepts only local
HarddiskVolumeShadowCopy device paths, and refuses persistent, exposed,
no-writers, imported or transportable snapshots. No arbitrary volume or
device path is accepted as an authoritative capture source.

Incomplete requester close attempts AbortBackup, then nonforced deletion
of known individual owned snapshot IDs after matching identity, followed
by exact-ID absence checks. No wildcard, volume-wide or unrelated
snapshot deletion is performed. Error or unknown state is retained.
Absence is point-in-time evidence, not proof against a still-pending
async operation. Durable snapshot ID journaling, interrupted-set
reconciliation, BackupComplete and actual package capture remain pending.
No CLI/service invokes the requester. No native VSS side effect has been
tested. Synthetic tests exercise status and mapping validation only.
The native uintptr call wrapper now marks pointer arguments as escaping
for syscall lifetime safety.

References:
- https://learn.microsoft.com/windows/win32/vss/determining-writer-status
- https://learn.microsoft.com/windows/win32/api/vss/ns-vss-vss_snapshot_prop
- https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-getsnapshotproperties

## Shadow-only inventory

The native wildcard scanner is shared between live preview and snapshot
inventory. The new internal shadow reader requires a complete supplied
mapping set, one unique original volume and snapshot/device identity per
member, and one set ID. The mapping records must be supplied by the future
same-session native VSS integration; their shape alone does not establish
authenticity. The reader translates original GUID paths into validated
local shadow-device paths, refuses unmapped volumes, ambiguous segments,
streams, relative paths and arbitrary device paths, and checks each
directory ancestor with a no-follow metadata handle before enumerating.
Directory checks are cached only within the immutable snapshot reader.

The scanner retains original paths and declaration ownership, empty
directories, native wildcard matching, exclusion review and reparse
boundaries. It re-enumerates the snapshot and never falls back to live
file matches, live environment expansion or live path resolution.
All exclusion declarations must have corresponding supplied observations.
Unknown exclusions, alternate sources and reparse boundaries remain review
items; the inventory does not assert completeness or capture bytes.
The current reader and inventory are not reachable from the CLI or
service. Same-session integration, authoritative exclusion resolution,
snapshot metadata and BackupRead stream capture, package encryption,
cleanup journaling and native snapshot acceptance are still required.

## Native NTFS backup stream capture

The internal shadow reader now shares its checked-directory traversal
with a no-follow object reader. It opens only a mapped shadow object
with synchronous GENERIC_READ, READ_CONTROL and ACCESS_SYSTEM_SECURITY
access and backup semantics. It refuses type mismatches and EFS objects;
there is no reduced-rights retry. Native BackupRead uses a fixed 256 KiB
buffer with bProcessSecurity enabled and releases its context on success
or failure. The production path does not enable additional privileges.
Microsoft documents that ACCESS_SYSTEM_SECURITY is needed for SACL
capture; actual privilege/descriptor coverage needs native acceptance.

A bounded framing parser transfers the exact WIN32_STREAM_ID headers,
names and payload bytes to a supplied writer, hashes the complete byte
stream and requires security stream presence and the expected reparse
stream relationship. It preserves known NTFS stream types, rejects
unknown or truncated streams and byte-budget exhaustion, and does not
skip bad data. Native file identity, link count, attributes, timestamps
and size are separately retained. No plaintext file or package is created
by these primitives; the future integration must supply an authenticated
encrypted sink and withhold publication after any failure. The presence
of a security stream is not independent proof of all ACL/SACL contents;
hard-link restoration, sparse ranges, reparse payload interpretation,
directory metadata and full coverage remain unverified. A temporary
ordinary-file/ADS test exercises native BackupRead without asserting
SACL access. The requester is still not wired to actual capture.

References:
- https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-backupread
- https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-win32_stream_id

## Draft encrypted recovery stream

The initial standalone encryption profile is local-ad-aes256gcm-rsa-oaep-sha256-v1-draft.
A fresh random AES-256 data key per envelope is wrapped with a separately
pinned canonical RSA 3072–4096-bit public recipient key (e=65537), using
RSA-OAEP/SHA-256. Private recipient material is not needed for capture.
A fixed versioned header binds the recipient pin, caller-supplied
operation binding digest and nonce prefix. The OAEP label binds the
header prefix. Each AES-GCM frame authenticates header hash, sequence and
length; an authenticated zero-length terminal frame and exact EOF are
mandatory. Frames are at most 256 KiB; a 1 TiB provisional maximum and
caller-supplied lower budget bound resource use. No plaintext spool is
created. Finish is explicit, and failure cannot be finalized.

Independent verification uses the recipient private key to authenticate
all frames and calculate the plaintext digest/length without emitting
plaintext. Recipient key possession does not authenticate the producer;
a signed manifest and externally retained expected digest are still
required. This is an internal stream primitive, not the final manifest,
package publication or recovery-set acceptance format. The profile,
limits, trust provisioning and off-host private-key custody are proposed,
not approved or deployed. No FIPS/CJIS validated-module claim is made.
The crypto module and regulated profile must be separately established.
The prior shadow-path refactor compile error (nil returned for string)
is corrected in the same change.

## Confidential manifest and signed public receipt (draft)

The local AD package has a single encrypted data stream and a separate
encrypted canonical JSON manifest. Each entry accounts for a consecutive
nonempty byte range with its own SHA-256, original canonical source
identity and type. Filesystem entries retain native IDs, attributes,
timestamps, link counts and sorted declaration indices. Logical metadata
entries are limited to requester XML, per-writer XML and directory
services; the schema does not claim these artifacts have been collected.
The manifest accounts for the full plaintext data length and digest,
and binds job, approval, reviewed profile, scope, operation and snapshot
set identities. Canonical decoding rejects duplicate or unknown fields.
Draft bounds are 100,000 entries, 64 MiB manifest and the existing 1 TiB
data-stream limit. Coverage and restore compatibility remain separate.

A minimal public receipt signs the exact ciphertext digests and sizes
of both envelopes, operation binding, recipient pin, encryption profile,
creation time and candidate state. It includes no original file paths
or complete plaintext job. The detached Ed25519 signature uses distinct
purpose GUIDON:LOCAL-AD-PACKAGE-RECEIPT:V1 and supplied producer pin.
The independent verifier requires an externally retained expected receipt
digest. Separate data and manifest envelope binding domains reject
role substitution. The supplied operation binding must eventually be
derived from an approved canonical operation identity. Producer key
provisioning and enforced separation from job and approval keys remain
future integration requirements.

These are format and signature primitives, not a complete package
reader/writer. Independent ciphertext hashing, per-entry plaintext
verification, inventory-to-manifest coverage, durable no-clobber
publication, native snapshot integration, and actual off-host key
custody are outstanding. No private keys are provisioned or persisted.
No changes to DC16 or legacy storage.

## Integrated streaming package candidate and verifier

The internal package writer now derives its operation binding from the
operation, exact job/approval/profile/scope digests, snapshot set and
recipient pin. It streams each native shadow object or bounded logical
metadata artifact directly into the data envelope, computes entry
offset/length/hash itself and retains native restore metadata. The
manifest envelope is produced after the data envelope finishes; the
receipt binds both exact ciphertext lengths and SHA-256 values. A failed
entry or write permanently poisons this in-process writer. No receipt
is returned for a failed package. Supplied producer, job and approval
pins must be distinct, but trusted provisioning is not implemented.

The independent reader first verifies the signed receipt against an
externally supplied expected digest and producer pin. It authenticates
and hashes the manifest ciphertext on the same read, validates canonical
manifest and operation binding, then authenticates the data ciphertext
while hashing every declared plaintext range across frame boundaries.
It requires exact coverage of the declared ranges, terminal frames,
EOF and both signed ciphertext identities. No plaintext is written to
disk. Only the bounded manifest is accumulated; authenticated data
frames are consumed internally and discarded. This is package byte
integrity, not completeness of AD coverage, proof of snapshot consistency,
filesystem durability, independent key custody or recovery eligibility.

Tests exercise a synthetic multi-frame package, receipt verification,
swapped/truncated/tampered envelopes, per-entry digest mismatch and
failure poisoning. The native shadow object adapter exists but no CLI
or service runs it. Actual inventory-to-manifest completeness, durable
publication, capture authorization integration and VSS completion remain
outstanding. No changes to deployed systems.

## Local create-only package storage

A fresh, validated destination GUID root contains a single directory
Guidon-AD-<operation UUIDv7>. The native writer rechecks drive/volume,
physical disk identity, capacity and freshness before creating it.
The caller must independently establish the full destination exclusion,
protected ACL and reservation/ownership gates. Existing directories,
including interrupted ones, are never reused, overwritten or deleted.
The root and operation directory are held against deletion. Fixed
create-new members are data.gad, manifest.gad, receipt.json and
receipt.sig. Each is flushed and closed. Native readback refuses
reparse leaves, cross-volume and multiple-link files, verifies size,
identity and ciphertext/receipt SHA-256, and holds read handles
against write/delete during candidate commit. Exact directory membership
is required. A final create-new commit.json is flushed and read back
only after the four members pass. The marker binds operation and both
receipt and signature digests; its state is explicitly
candidate_files_flushed_volume_durability_unverified.

This does not assert power-loss-safe publication: volume/directory
metadata durability, ACL provisioning, persistent reconciliation and
independent recipient-key verification remain separate requirements.
An existing marker alone cannot establish validity; independent
receipt pin/digest and package verification remain required. No automatic
repair or resume occurs. No native capture caller is enabled.
Windows CI tests use ordinary temporary directories with synthetic
payloads, test independent package verification, refusal to overwrite,
and interrupted directory retention. Production GUID volume and gMSA
access remain untested. No live destination is touched.

## Candidate reconciliation and volume flush boundary

Reconciliation independently opens the exact operation directory and
five fixed members, requires externally supplied receipt and commit
digests and producer pin, verifies the signature and marker binding,
hashes both ciphertext files, and holds native read handles against
write/delete through final identity and membership checks. It neither
repairs nor resumes interrupted storage. Missing, conflicting, altered,
or unreadable members remain held. No recipient private key is needed
for this ciphertext-only check. It does not replace the off-host
plaintext/per-entry verifier or establish AD recovery eligibility.

A separate internal administrative boundary can perform a volume-wide
FlushFileBuffers after reconciliation while member handles remain held.
It revalidates the signed drive, volume GUID, GPT disk identity and the
actual opened volume extent; it uses the exact GUID device without a
trailing slash, requests write access solely for the flush, and never
writes raw bytes, locks/dismounts volumes or enables privileges. Microsoft
requires administrative privileges for this operation. Do not grant the
ordinary gMSA broad administrator membership to make it succeed. The
future privileged execution boundary must independently enforce
authorization, source exclusion and continuous ownership. No executable
calls the flush path. A successful flush request is not hardware or
power-loss persistence proof. No claim is made that storage controllers
honor flushes; external durability acceptance and persistent state
integration remain required.

Tests extend the temporary-directory package round trip with read-only
reconciliation, wrong expected marker, injected flush failure, tampered
ciphertext and refusal to flush invalid packages. Actual volume flush
and gMSA behavior are not tested by these fixtures. The previous
publication loop also now aggregates held-file close errors into the
outer result rather than a shadowed loop-local error.

Reference: https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers

## Snapshot inventory-to-package accounting

The shared scanner now retains exact declaration indices for reparse
leaves as well as files and visited directories. Snapshot junction
observations use the checked shadow parent and no-follow leaf reader.
The initial capture candidate supports only the observed standard SYSVOL
domain/staging junction relationships and DFSR private link, as reparse
objects under the recursive DFSR wildcard declaration. The private
target is never opened or treated as covered. Its recovery semantics
remain a review item. Unknown junctions, unresolved exclusions, alternate
sources, registered mount crossings, incomplete enumeration and ambiguous
object ownership block this capture plan.

A deterministic plan deduplicates exact original paths while preserving
all declaration ownership, ordinary directories and reparse leaves.
Case variants, missing declaration coverage, missing enumerated parents
and conflicting types are rejected. The package adapter streams each
planned object once, matches all filesystem manifest entries against
the plan, and adds the original snapshot inventory as an encrypted
logical metadata entry. It poisons the package on failure. No plaintext
spool, target traversal or live path fallback is added.

This accounts for observed inventory, not complete directory-service
recovery. Native exclusion semantics, DFSR private-state coverage,
writer XML/requester XML, actual VSS session binding, SACL access,
directory-service data and supported restoration are still required.
No executable invokes capture. Tests use synthetic inventories and
exercise duplicate ownership, missing/extra manifest entries and
refusal paths; native SYSVOL junction capture remains untested.

## VSS recovery documents and completion primitives

The same native requester retrieves the exact selected writer metadata
documents with IVssExamineWriterMetadata::SaveAsXML (SDK slot 12).
Each document is checked against its native writer class and instance
identity. The wire representation is exact BSTR UTF-16LE code units
without its terminator or an added BOM, not reserialized XML. A
bounded individual and aggregate length protects memory use. The
encrypted manifest's writer/<instance UUID> logical entries and
requester_xml entry use this representation. No documents are written
to plaintext files by these methods.

SetBackupSucceeded is provided for each explicit selected component.
The coordinator must establish full component data coverage and
protected storage before calling it. The final requester XML is read
after these flags and PostSnapshot, as documented by Microsoft.
BackupComplete is separately gated on successful persistence of the
final document/package, followed by selected writer-status validation.
A failed persistence callback does not dispatch BackupComplete.
A confirmed completion event is not subsequently aborted, even if
post-completion writer status fails; owned snapshot cleanup still runs.

These are internal native primitives only. A successful callback is
not itself evidence of protected durability or complete coverage.
No caller currently sets component success or dispatches completion.
The actual coordinator must bind the same-session source inventory,
all writer metadata, protected package persistence, signed authorization,
durable snapshot IDs and exact completion evidence. If completion is
attempted but its result is unknown, reconciliation is required; abort
does not undo a completed event. Native VSS side effects remain untested.

References:
- https://learn.microsoft.com/windows/win32/vss/overview-of-actual-backup-of-files
- https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-setbackupsucceeded
- https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-backupcomplete

## Unified same-session capture coordinator

The native coordinator now sequences one COM requester, same-session
review/reservation, component selection, snapshot-set definition,
journal of exact IDs, PrepareForBackup, DoSnapshotSet, matching native
device maps, writer XML, capture, explicit coverage gate, component
results, final requester XML persistence, BackupComplete, writer status
and unconditional cleanup. Each mandatory callback must be supplied
by trusted internal integration; failure stops the sequence. No
executable calls the coordinator. Fake-native tests check ordering and
failure short-circuiting, including journal, coverage and persistence.

Recovery-side adapters now construct the draft capture contract from
the active requester inventory without a second COM security
initialization. They connect shadow enumeration, object capture,
selected writer XML and observed service configuration to the same
encrypted package writer. The service observation is evidence, not
complete service backup. The recovery-side complete-coverage function
deliberately refuses success until actual coverage is established.
The coordinator must not signal successful VSS completion on these
partial observations. Protected job admission/reservation, durable
snapshot journal and storage/key provisioning are not yet wired to
this coordinator; no live native capture is enabled. Cleanup errors
are retained and successful requester release is not crash proof.

## Same-session admission and pre-prepare journal

The worker admission checks share a lock-held implementation with the
new internal same-session review/reservation hooks. These hooks retain
the shared mutex, independently verify job/approval/profile and live
scope, check legacy ownership and replay state, exclude every observed
AD source and WSB critical-volume physical disk from the destination,
recheck signatures after the critical-volume query, and create the
five permanent replay claims. Critical volumes are used for destination
safety only, not added to the AD snapshot or captured as OS backups.
The native coordinator can use reviewAndReserve and journal as its
first two hooks; no executable calls them yet.

The new protected HKLM64 LocalADCapture\\State\\SnapshotJournals parent
must be independently provisioned with the existing state owner/DACL
profile. A create-only journal records exact operation/claim digest,
set ID, sorted source-volume/snapshot IDs and observation time before
PrepareForBackup. It requires the exact five reconciled replay claims,
writes using RegFlushKey, reopens and verifies canonical bytes. No
raw signed job, nonce, protected file data or device path is persisted.
Oversized journals are refused rather than truncated. A partial claim
or journal remains held. The initial lab profile refuses any earlier
AD claims or journals, including on unrelated destinations, until a
reviewed terminal cleanup/reconciliation authority is implemented.
This is a deliberately restrictive first-capture gate, not the final
recurring backup policy. The current legacy conflict path continues
to check AD replay claims; cross-destination crash-history integration
is still required before enabling these hooks.

Coverage, actual privilege/ACL provisioning, protected key provisioning,
completion evidence and native capture acceptance remain unestablished.
The journal does not assert that a snapshot was created or deleted.

## Public trust provisioning and temporary backup-read token

Initialize-GuidonLocalADCaptureTrust.ps1 provisions a fresh independent
HKLM64 LocalADCapture namespace for the exact gMSA, using pinned public
job, approval, producer and recovery recipient material and the reviewed
profile digest. It creates the six protected state parents, refuses an
existing root and does not reset partial provisioning. Native loading
checks the exact protected owner/DACL, authority bytes/pins, canonical
RSA SPKI (3072–4096 bits, e=65537), producer identity and distinct key
pins. The script is administrator-only and assumes stopped workers and
no concurrent administrative changes. It performs no private key
generation/import, privilege assignment or service activation. Only
public input files are permitted; native validation is still required.
The transient producer private key matching helper checks identity
against the protected public key; actual authenticated delivery or
purpose-specific signing-provider integration remains outstanding.
Private recipient material belongs outside the protected forest.

The native read boundary uses a dedicated disposable locked OS thread,
refuses existing impersonation, enables only already-present
SeBackupPrivilege and SeSecurityPrivilege on a temporary impersonation
token and refuses ERROR_NOT_ALL_ASSIGNED. The snapshot enumeration and
BackupRead stream pass share that single thread, with no COM requester
calls on it. The original requester and ownership mutex stay on their
original thread. All reads are synchronous and the temporary thread is
discarded after reversion, including failure. The primary process token
is not modified. The admission hook probes these rights before reserving
the operation and validates package trust against the signed profile.
No rights are granted automatically. SeSecurityPrivilege is sensitive:
explicit review of assignment, token scope and SACL coverage is required.
No actual gMSA or volume flush test is implied. No executable is enabled.

References:
- https://learn.microsoft.com/windows/win32/secauthz/sacl-access-right
- https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges

## Operation-bound producer and independent security-stream comparison

A transient in-memory producer now binds the independently pinned key
to the exact operation, job and approval digests and reviewed profile.
Only local package finalization can consume it. The admission-side
finalizer requires the held lock, reservation and journal, verifies
the manifest against the reserved operation, and reloads protected
trust before signing. Any attempted finalization consumes and clears
the owned key buffer, including refusal. Go memory erasure is best
effort. No private key file, registry value, command argument or
environment-variable ingress is introduced. Authenticated delivery
and actual producer custody remain outstanding; no executable calls
this boundary. Component coverage remains a prerequisite.

The production native BackupRead reader independently retrieves the
owner, group, DACL and SACL security descriptor via GetSecurityInfo
on the same mapped shadow handle. It requires a valid self-relative
descriptor and exact byte equality with the captured security stream.
A mismatch or unavailable full descriptor invalidates the object.
This initial conservative comparison may refuse semantically equal
descriptors with different binary representations; native acceptance
must establish whether that occurs, and any correction must compare
actual security semantics rather than skip SACL verification. The
ordinary temporary-file test still tests transport only; the new
synthetic test covers comparison refusal. No production SACL capture
claim is made before native acceptance.

## Independent ordinary data-stream accounting

Correct the native descriptor pointer representation to retain the typed
pointer returned by GetSecurityInfo rather than converting a stored
uintptr back into a pointer. This addresses the previous go vet failure;
the preceding unit tests had passed.

For ordinary files and directories, capture now compares bounded
BackupRead data stream names and lengths with FileStreamInfo from the
same shadow handle. The unnamed file stream must also match the native
file length. Named streams must all be represented exactly once;
an independently observed zero-length unnamed stream may be omitted.
Sparse-block coverage is explicitly held until its extent accounting
is implemented. Reparse data-stream coverage remains a separate review.
This is stream-set/length evidence, not independent hashing of source
contents or full directory-service coverage. The native ordinary-file
fixture now checks both unnamed and alternate data streams.

## Actual-byte engineering capture candidate

The successful backup path remains gated on complete coverage and
persistence. A distinct internal candidate coordinator now reuses its
native same-session sequence, captures the actual mapped shadow data
and selected writer documents, saves a pre-success requester document
under the distinct encrypted candidate_requester_xml logical name,
and persists an explicitly coverage-unverified package. It never
sets component success or calls BackupComplete. The native close
path aborts the unfinished backup and attempts owned snapshot cleanup.

The candidate runner connects the existing reservation, pre-prepare
journal, pinned producer, encrypted native capture and readback
publication. It requires the exact signed AD copy operation and a
reviewed candidate-only profile/custody boundary. It captures only a
subset of the authorized copy operation, never authorizes restoration.
The encrypted capture_coverage report counts actual declaration
ownership and requires the configured nonempty NTDS database,
nonempty core Registry writer hive files, and DFSR declared file data.
DNS completeness, DFSR private-state treatment and authoritative
recovery semantics, and cross-installation registry/AD restoration
remain explicitly unresolved. A successful candidate is not a
successful backup. The requester XML deliberately lacks success flags.
No executable calls the runner; authenticated transient producer-key
delivery and destination ACL/custody checks must be integrated before
a native DC test. Simulated native tests require that candidate mode
never dispatches completion even on a successful publication.

## Dedicated candidate worker and local transient ingress

The recovery-worker binary now has a dedicated demand-start
service-ad-candidate SCM mode and submit-ad-candidate client. Service
registration and start remain administrative steps; no installer
starts it automatically. The service must execute as the exact
gMSA, receives one bounded message through a first-instance local
named pipe with a protected SYSTEM/Administrators/worker DACL and
remote-client rejection, and has a two-minute admission deadline.
The client verifies the pipe server PID against the fixed running
SCM service and checks its process-token SID before sending. It uses
identification-only security QoS to refuse server impersonation of the
administrator. The binary frame contains GADJOB01, four little-endian
uint32 artifact lengths, a 36-byte receipt signature UUID, 32-byte
producer seed, then exact job/signature/approval/signature bytes.
Secrets are accepted from stdin by the client, never arguments,
registry or log. The message and owned private buffers are cleared
best effort. Signed authority, scope and operation validation remain
mandatory after transport. No remote pipe or generic command endpoint
is enabled. The result event includes candidate stage/count/digest
evidence only; submission does not mean capture success.

The destination volume root must have exact native-normalized
protected owner/DACL O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)
(A;OICI;0x1201bf;;;WORKER-SID) before reservation and before package
creation. This strict initial profile is not an automatic ACL change
or WORM guarantee. The administrator must prepare a fresh dedicated
disk, verify inheritance, and retain independent custody. No existing
G: or H: recovery disk is selected or altered. Native pipe transport,
root ACL normalization, service registration, producer-key custody
and DC16 capture must still be tested; CI is not native DC acceptance.

## Initial lab issuance and operator preparation

The existing guidon-local-policy executable now has three separate AD
verbs: ad-generate-custody (off-DC only, under an independently secured
parent), ad-issue-job (explicit reviewed scope and profile) and
ad-approve-job (explicit operation and exact independently pinned job).
The job and approval signing authorities are ephemeral and separate.
The approval expires within fifteen minutes and cannot outlive the job.
No MFA or independent human approval is claimed by these lab commands.
The recipient private DER and producer seed are sensitive files held
under the operator's independently verified off-DC ACL. The private
recipient must never be copied to the protected forest. The producer
seed is read by the local submission client through stdin; the client
can assemble the binary message from separate signed artifact files
without staging the secret-bearing frame on disk. Windows mode bits
alone do not prove private file ACL protection.

Before a DC16 candidate test, use a new dedicated empty GPT/NTFS disk
(not either prior recovery disk), collect ad-capture-contract with the
actual drive and minimum, independently review its scope and the draft
candidate profile, provision exact public trust, verify the required
gMSA rights and dedicated disk ACL, then register the demand-start
GuidonADCaptureCandidate service with the pinned worker executable
and explicit limits. Do not start any capture on the old G: or H:
disks. The native service/pipe, provider access, destination ACL and
VSS copy semantics remain acceptance gates. A full executable runbook
must use the actual observed destination identifiers; no placeholder
identifier may be signed or used to modify storage.

### Native destination preparation observation

DC16 destination preparation on 2026-12-13 observed a fresh GPT/NTFS
disk and an Administrators-owned protected DACL with the exact three
required ACEs. Windows set the DACL auto-inherited control flag (AI).
The verifier now accepts this flag on a still-protected DACL while
requiring exact owner and ACEs; it does not accept inherited ACEs,
unprotected ACLs or changed access masks. No on-disk ACL modification
is required by this correction. The discovery result is not yet a
native worker custody verification or a completed capture.

## DC16 native writer schema observation and explicit FULL candidate

DC16 reported Registry schema 0, DFSR 323, NTDS 256 and every
selected declaration mask 3855 (0xF0F). None advertised COPY (0x10).
Microsoft VSS_BACKUP_TYPE documents full semantics for writer data
when COPY is unsupported. The strict COPY path stays unchanged.
An independently signed ad_directory_services_full_candidate job
with local_ad_full_candidate_v1_draft profile now explicitly permits
VSS_BT_FULL only for the candidate coordinator. Issue with
ad-issue-job -full-writer-candidate and separately approve exact bytes.
The native selection remains the AD writers and their required
dependency closure, not all system writers or a whole-system backup.
The FULL candidate exposes no successful component or BackupComplete
operations; it aborts the unfinished requester during cleanup. No
guarantee of absence of writer-side effects is made until native
testing; use only the isolated lab after reviewing this profile.
Neither backup mode can claim restore eligibility. The reviewed
profile digest and job/approval must be provisioned independently.
Reference: https://learn.microsoft.com/windows/win32/api/vss/ne-vss-vss_backup_type

DC16 effective SeSecurityPrivilege was assigned only to BUILTIN
Administrators; Backup Operators already has SeBackupPrivilege.
The worker requires both existing privileges; no account rights are
changed by this code. Assign the sensitive security right only to the
dedicated lab gMSA if explicitly approved, preserve the existing
administrators assignment and verify a fresh service token.
