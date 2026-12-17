# AD local recovery — DFSR and system-state review

Status: development recovery design; no restore authorization.

## Decision

Retain the original DfsrPrivate junction observation and authenticated bytes.
Do not traverse its original target, replay it into staging, delete the private
database, or silently omit it from complete restoration. Its presence is not
proof of private-state capture. A supported authoritative SYSVOL recovery path
is a candidate alternative, not an established replacement for missing state.

The initial DC16 lab is a single-domain-controller scenario. Non-authoritative
SYSVOL recovery normally needs a healthy replication partner. For first-DC
forest recovery, evaluate authoritative SYSVOL initialization after supported
AD system-state recovery in an isolated recovery environment.

## Microsoft references

- [Authoritative synchronization of DFSR-replicated SYSVOL](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-authoritative-recovery-sysvol):
  describes system-state restore with wbadmin authsysvol or msDFSR-Options
  and event 4602 as an initialization check.
- [DFSR authoritative/non-authoritative synchronization](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/force-authoritative-non-authoritative-synchronization):
  describes membership and service sequencing; requires recoverable SYSVOL data.
- [Registry keys and values for backup and restore](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore):
  documents the DFSR SYSVOL restore notification value for system-state backup applications.
- [In-box VSS writers](https://learn.microsoft.com/en-us/windows/win32/vss/in-box-vss-writers):
  documents NTDS backup expiration metadata, critical-volume system state, and DSRM restoration.

## Acceptance gates

1. Authenticate capture and review selected writer/component declarations,
   exclusions, restore methods and backup metadata. Compare required system
   state coverage with captured evidence; a three-writer candidate is not
   automatically a complete system-state backup.
2. Check exact ordinary and junction streams via the existing held encrypted
   range reader. Reconstruct mapped SYSVOL aliases only against isolated targets.
3. Establish an independently authorized isolated recovery host/storage and
   protect plaintext from other principals, including inherited source ACLs.
4. Establish the applicable system-state/DSRM restore procedure, including
   NTDS expiration, registry, DNS and VSS restore semantics.
5. Demonstrate authoritative SYSVOL recovery on the isolated first DC, fresh
   event 4602 plus healthy DFSR state, SYSVOL/NETLOGON shares and policy
   content/ACLs; validate AD and DNS separately.
6. Only then review whether private state may be reconstructed instead of
   restored for the specifically approved recovery profile. No general
   exception to the current held-junction rule is authorized.


## NTDS expiration observation and interpretation

On the Server 2016 DC16 lab capture candidate, AdminBox authenticated
the existing package and retrieved the native NTDS database component
metadata with `IVssComponent::GetBackupMetadata`. The captured metadata
was 46 UTF-16 units with SHA-256
`43f8e2d66927f028553c54f27da07c4ed562b06b32731823fe07780719812251`.
The opt-in diagnostic returned `ExpirationTime=13457314957;WriterlessRestore=Y`.

The receipt digest was independently matched and a subsequent read-only
LDAP query observed an explicit 180-day tombstone lifetime. Interpreting
the numeric value as seconds since 1601-01-01 UTC yields the following
correlation (UTC):

| Observation | Timestamp |
| --- | --- |
| Operation UUIDv7 time | 2026-12-14T23:02:12.728Z |
| Inferred capture (expiration minus observed lifetime) | 2026-12-14T23:02:37Z |
| Authenticated receipt creation | 2026-12-14T23:02:52.8603777Z |
| Inferred expiration | 2027-06-12T23:02:37Z |

The inferred capture is 24.272 seconds after the operation UUID time
and before receipt creation. This corroborates the format on one lab
capture, not Microsoft's private serialization contract, capture-time
tombstone policy, the source clock, or behavior on other Windows builds.
Microsoft documents the [NTDS expiration requirement](https://learn.microsoft.com/windows/win32/vss/in-box-vss-writers)
and [tombstone lifetime attribute](https://learn.microsoft.com/windows/win32/adschema/a-tombstonelifetime),
but does not specify this string encoding in those references.

The requester review retains native HRESULT, UTF-16 length and digest,
matches the exact captured selection, then interprets only the unique
NTDS writer / database component named `ntds` (type 1). The bounded grammar
requires canonical positive decimal seconds, the exact field order, and
a single `Y` or `N` flag; extra, malformed, out-of-range, or unrecognized
contents provide no interpretation. Field extraction is in memory;
normal review does not emit the original string. Inferred UTC is compared
against the supplied review time; equality is inferred expired. The flag
is reported literally and never used to waive writer or recovery policy.
All parsed values remain semantics-unverified, including inferred future
expiration. Missing, unavailable, mismatched, and malformed metadata must
never become a positive eligibility decision.

| Report field | Meaning |
| --- | --- |
| NTDSExpirationState | Explicit selection, getter, parsing or inferred clock-comparison state |
| NTDSExpirationFormatState | Observed grammar interpretation unverified, or unrecognized/malformed |
| NTDSInferredExpirationUTC | Inferred UTC timestamp, only for recognized grammar and matched identity |
| NTDSExpirationReviewUTC | Supplied review clock, not independently attested |
| NTDSWriterlessRestoreFlag | Literal flag, not permission to restore |

The interpretation is report-only. No capture scope, BackupComplete
state, DFSR hold, system-state gate, or live restoration authority changes.
Further independent evidence on supported Windows versions and restore
behavior is required before any recovery eligibility rule is introduced.

## Saved VSS document memory ownership

Both saved-document readers allocate their bounded native UTF-16 BSTR
using the typed output parameter of [SysReAllocStringLen](https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-sysreallocstringlen).
They validate the returned unit count, release the consuming native
metadata object first, wipe the BSTR payload, and release the allocation
exactly once. The native fixture examines the live allocation before
freeing; it does not inspect freed memory. This removes the uintptr-to-
pointer reconstruction flagged by Go static analysis without dropping
the native memory cleanup or changing writer, requester, or recovery
authorization behavior.

## Read-only system-state coverage planner

The DC16 Server 2016 census observed 11 writers, including 10 reporting
system-state usage (the existing core candidate includes three). Nineteen
components had the generic NOT_SYSTEM_STATE exclusion flag clear; one System
Writer component (Win32 Services Files) explicitly excluded itself via
VSS_CF_NOT_SYSTEM_STATE. These counts are flags, not an executable selection
or proof of capture. The WSB provider observed the unlettered System
Reserved and C: critical volumes. ASR separately declared four volumes,
four disks, an ASR component and BCD. Its disk/volume inventory is not
authority to read all disks or overwrite any disk during restoration.

The `guidon-ad vss-system-state-plan` command reuses native VSS metadata
discovery, the bounded WSB critical-volume query and native single-disk
extent validation. The two observations are separately timestamped.
The existing signed AD core capture policy and candidate format are not
changed. No component is added to a requester and no capture, staging,
restore or destination write is initiated. WSB provider failures, malformed
inventories, invalid critical volume IDs, and unsupported disk extents
are errors, not successful empty reports.

- [System-state writer inclusion and additional files](https://learn.microsoft.com/windows/win32/vss/locating-additional-system-files)
- [VSS component flags](https://learn.microsoft.com/windows/win32/api/vswriter/ne-vswriter-vss_component_flags)
- [ASR recovery metadata and critical extent selection](https://learn.microsoft.com/windows/win32/vss/using-vss-automated-system-recovery-for-disaster-recovery)

### Planner boundaries and data dictionary

| Field | Meaning |
| --- | --- |
| system_state_writers | Native usage 1 or 2, independent of component selectability |
| ad_core_candidate_writers | Current existing AD core policy result, not the contents of a prior package |
| additional_system_state_writers | System-state writers outside that current core selection |
| flag_required_components | Components with system-state usage and NOT_SYSTEM_STATE bit clear; ASR included only as metadata accounting |
| flag_excluded_components | Components whose system-state writer sets NOT_SYSTEM_STATE |
| writers[].components[].disposition | Observed file-declaration, flag, ASR-shape or review classification; not AddComponent instructions |
| critical_volumes | WSB volume GUID roots plus native disk number; no drive-letter inference |
| asr_critical_volume_matches | Critical volume GUIDs with a flag-required ASR volume observation |
| asr_critical_disk_matches | Distinct critical disk numbers with flag-required ASR disk observations |
| required_dependency_edges | Dependencies declared by flag-required components; unresolved or outside-required targets explicitly reported |
| blockers | Fixed review conditions; payload, special files, exclusions, ASR and restore coverage remain unestablished |

The ASR parser recognizes the observed logical-path/name shapes solely
to correlate identities. Unrecognized shapes, unmatched critical volumes
or disks, ambiguous required writers, unknown flags, and unresolved
dependencies remain explicit review barriers. Generic flags do not
alone establish ASR selection, dependency closure, metadata-only writer
handling, source file coverage, or bootable restoration.


## Read-only system-state file declaration planner

`guidon-ad vss-system-state-file-plan` obtains one fresh VSS writer
inventory and one WSB critical-volume observation. The existing system-state
planner validates and accounts for these observations first. The file
planner then retains writer-owned file sets without enumerating descendants
or reading file contents. It reports ordinary flag-required component
declarations and writer-level includes separately from excluded components,
ASR metadata, writer exclusions, snapshot exclusions and alternate restore
mappings. A writer-level include is not an assertion that the same file is
required by a particular component.

Snapshot exclusion declarations are retained from **every** observed writer
(including the non-system-state optimizer), along with the availability of
each writer's extended metadata interface. Writer exclusions remain owned
by their declaring writer; snapshot exclusions are not interchangeable with
writer exclusions. No exclusion match is inferred from a live root lookup.
Native masks and alternate paths are retained, not interpreted as permission
to read other paths or select a backup type.

Exact declared ordinary source and exclusion roots are deduplicated before
metadata lookup. Relative, remote, device and ambiguous pathname shapes are
held; failed local metadata lookups remain unresolved. Exclusion-only roots
do not count as source volumes. A critical volume with no matching ordinary
source root remains a volume-level coverage gap, not proof that the volume
is unnecessary. Registered mounted folders beneath ordinary recursive
source roots are correlated using the existing bounded native enumeration;
neither mounted-folder targets nor other reparse points are traversed.
A root handle may resolve an existing reparse path; ordinary reparse
boundaries and a consistent snapshot tree remain unverified.

For Server 2012 and later, the Microsoft [system-state guidance](https://learn.microsoft.com/windows/win32/vss/locating-additional-system-files)
describes an explicit recursive DRM exclusion and an explicit licensing-file
inclusion requirement. Record the documented DRM path as a separate policy
observation, not a writer declaration; the referenced licensing list is
not established by that document and must not be guessed. A missing live
DRM root is not proof that no matching files will exist in a snapshot.


### Native exclusion root dispositions

DC16's file planner observed 12,797 declarations, including 12,773
flag-required component declarations (12,747 from System Writer). All 1,370
ordinary source roots resolved to the OS volume. Eight of twelve exclusion
roots did not resolve. The later read-only registry and metadata review
identified seven file/path-not-found observations (six Outlook roots and
the documented DRM root). The optimizer also declared the single-rooted
`\System Volume Information\Heat` path with recursive `*.*`, corresponding
to the observed Storage Tiers Management registry rule. Its rule did not
explicitly name a volume or use the documented [`$AllVolumes$` variable](https://learn.microsoft.com/windows/win32/vss/excluding-files-from-shadow-copies).

The planner preserves the underlying native [Win32 error code](https://learn.microsoft.com/windows/win32/debug/system-error-codes--0-499-)
and stage in addition to the existing diagnostic and unresolved-root state.
Only error 2 or 3 returned by the actual
[OPEN_EXISTING metadata handle open](https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew)
qualifies as a live root not-found observation. The code does not parse
localized error messages. Access-denied results and errors from expansion,
token handling, final-path lookup, or resolved-volume validation are not
classed as an absent live root. A not-found open may also reflect an
unreachable reparse target; it is not a proof that a directory entry or a
matching file is absent from a consistent snapshot.

An exclusion-only, valid single-rooted path is recorded as volume-relative
with unbound scope and is not passed to the native path resolver. No current
drive, specific critical volume, or all-volume interpretation is assumed.
UNC/device paths, traversal segments, wildcard roots, and a volume-relative
path also declared as a source remain refused by ordinary source validation.
Neither the registry nor snapshot contents are modified or interpreted as
authoritative by this planner. The native declarations, exact filename
patterns, and recursion flags remain retained for later review.

The unresolved exclusion total remains unchanged by classification: missing
live, unbound relative, and other unresolved counts partition that total.
The same root may be both source and exclusion; a missing shared root is
still a source failure. No matching/coverage blocker is cleared by these
diagnostics. System Reserved critical-volume capture, licensing file
coverage, and actual snapshot exclusion matching remain separate gates.

### File plan data dictionary

| Field | Meaning |
| --- | --- |
| system_state | The existing independent writer/critical-volume gap report for the same observations |
| declaration_counts | Number of raw descriptors by role, not distinct files or matching file count |
| declarations[].role | Required component, writer include review, flag-excluded component, ASR metadata, writer exclusion, snapshot exclusion, or restore mapping |
| declarations[].file_set | Exact native kind, path, filename specification, recursion, alternate location and optional raw backup-type mask |
| declarations[].root_observation_requested | True only for ordinary source or writer/snapshot exclusion root lookups; does not indicate lookup success |
| snapshot_exclusion_writers | Writer class/instance, extension observation state and declaration count, including non-system-state writers |
| roots[] | Exact declared path, expanded path, metadata-resolved volume/path when available, source/exclusion roles, and WSB critical-volume correlation |
| source_roots / exclusion_roots | Unique declared paths in each role; a shared path counts once per role |
| unresolved_source_roots / unresolved_exclusion_roots | Roots without successful live metadata resolution, not missing-file counts |
| missing_live_exclusion_roots | Exclusion roots whose metadata open returned Win32 2 or 3; subset of unresolved, not snapshot absence |
| unbound_volume_relative_exclusion_roots | Exclusion-only single-rooted paths with no established volume scope; subset of unresolved |
| other_unresolved_exclusion_roots | Remaining unresolved exclusions, including access denied or later metadata failures |
| roots[].resolution_state | Live resolved, open not-found, access denied, volume-relative unbound, or other resolution failure |
| roots[].failure_stage / win32_error_code | Operation stage and optional native numeric error; no code inferred from diagnostic text |
| source_volumes | Distinct volumes resolved from ordinary source declarations only |
| source_volumes_outside_critical | Source volumes not present in WSB critical inventory; review, not permission to include them |
| critical_volumes_without_source_roots | WSB critical volumes without an observed ordinary source root; no volume-level capture evidence |
| recursive_roots / volume_mounts | Source-only registered mounted-folder observations and potential crossing relationships |
| special_files | Documented DRM exclusion with matching unverified; unresolved licensing-file inclusion policy |
| blockers | Union of system-state and declaration-level review gates; no coverage or recovery eligibility promotion |

### File planner code map and flow

- `InspectADSystemStateFilePlan`: live read-only metadata collection.
- `buildADSystemStateFilePlan`: validate through the existing planner;
  classify descriptors; collect roots; correlate critical volumes;
  observe registered mount boundaries; publish fixed review gates.
- `systemStateFileSetKind`: distinguish native file descriptor groups.
- `observeSystemStateFileRoot`: preserve native error classification and hold volume-relative exclusions without lookup.
- `sourceMetadataOpenError`: retain CreateFileW error stage and native error wrapping.
- `validateSystemStateFileRoot`: reject unsupported root path shapes before
  the existing native metadata-only resolver.
- `inspectADDeclaredRecursiveMounts`: shared declaration/root projection
  of the existing mounted-folder observer; both callers retain native
  enumeration budgets and bound cumulative root/mount correlations.

```mermaid
flowchart TD
    A[Native VSS writer inventory] --> C[Existing system-state planner]
    B[WSB critical volumes and disk identities] --> C
    C --> D[Classify declarations by writer and component]
    D --> E[Ordinary source and exclusion roots]
    D --> F[Retain held, ASR, mapping metadata]
    E --> G[Metadata-only root resolution and volume correlation]
    G --> H[Registered recursive source mount boundaries]
    H --> I[Review-required observation]
    F --> I
```

The existing signed AD core selection, admission, requester behavior and
recovery staging policy are unchanged. No VSS component addition,
snapshot request, backup completion, file extraction, account-rights
change or restore is part of this command. The result is not proof of
system-state capture or authorization.


## Read-only critical-volume and partition inventory

`guidon-ad vss-system-state-critical-volumes` runs the existing
writer/critical-volume/file-declaration planner once and then independently
observes metadata for the WSB critical volume GUIDs. DC16 has two critical
volumes and one ordinary source-volume identity. The unlettered System
Reserved NTFS volume was observed at 500 MiB in the WSB census, but has
no ordinary source roots. This remains a separate volume-level coverage
requirement, not permission to read its payload.

- Existing `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` validation retains the
  single disk number, starting byte offset and byte length instead of
  discarding the geometry. Repeated observations must agree with the
  previously observed WSB-bound disk number.
- `GetVolumeInformationW`, `GetDiskFreeSpaceExW`, and
  `GetVolumePathNamesForVolumeNameW` preserve filesystem type, label,
  volume serial, filesystem flags, caller-specific space information,
  and observed drive/mounted-folder paths. No drive letter is needed to
  query a GUID volume; the destination NTFS requirement is not applied.
- `GetWindowsDirectoryW` plus the existing metadata-only native path
  resolver identifies the current Windows directory's actual volume
  independently of drive letters. It does not identify boot firmware,
  active BCD contents, or prove that Windows can boot from the volume.
- For a newly correlated single-disk extent, query
  [IOCTL_DISK_GET_DRIVE_LAYOUT_EX](https://learn.microsoft.com/windows/win32/api/winioctl/ni-winioctl-ioctl_disk_get_drive_layout_ex)
  at most once per disk through the existing bounded metadata query
  (`readDiskLayoutMetadata`, zero desired access). The shared native
  reader, ABI sizes and 256-entry limit remain unchanged; the narrower
  observation decoder is separate from the existing capture-layout
  decoder and destination policy. The AMD64 parser retains MBR signature and type/boot flag or
  GPT disk GUID and partition type/identity/attributes. Only a unique
  exact offset-and-length match on the same disk is a partition identity
  match. Unused entries and extended container entries are not ordinary
  partition identities. A dynamic, unknown, raw, missing, overlapping,
  duplicate, or inconsistent layout remains under review.
- Independently reported metadata and layout failures are retained.
  The planner does not substitute a different disk, enumerate all ASR
  disks, bind an exclusion, or add a source. The source-root and
  critical-volume inventories are separately observed, not an atomic
  disk snapshot.

### Critical-volume data dictionary

| Field | Meaning |
| --- | --- |
| os_directory / os_volume_state | Native Windows directory and resolved volume, checked against WSB critical inventory |
| volumes[].metadata.file_system | Native filesystem name, volume label, serial and flags; not filesystem recovery compatibility |
| volumes[].metadata.space | Native quota-sensitive caller capacity and free bytes; not physical extent length |
| volumes[].metadata.mount_paths | Observed drive/mounted-folder paths; an observed empty list is distinct from unavailable paths |
| volumes[].drive_letter_state | Drive letter observed, no letter observed, or observation unavailable |
| volumes[].extent | Single native disk number, offset and length, checked against prior WSB-bound disk identity |
| volumes[].partition / partition_state | Exact unique partition correlation or explicit unavailable/mismatch/ambiguous state |
| disk_layouts | Read-only disk metadata for verified extent disk numbers; MBR/GPT IDs and partition entries, not disk payload |
| partition_identity_matches | Unique critical extent-to-partition matches, not restorable partitions |
| critical_volumes_without_source_roots | WSB critical volumes lacking resolved ordinary source-root evidence; exclusions are not sources |
| volumes_without_drive_letter | Count of volumes with successful mount-path census and no observed letter |
| volumes[].capture_coverage_state / coverage_state | Always not established in this observation |
| blockers | Union of existing file-planner review gates and additional volume/partition metadata gaps |

### Native critical-volume code map

- `InspectADSystemStateCriticalVolumePlan`: one existing file plan,
  OS directory identity and read-only WSB volume metadata correlation.
- `readSingleDiskExtent` / `decodeSingleDiskExtent`: retain validated
  extent geometry while preserving the existing `singleDisk` policy.
- `readADCriticalVolumeMetadata` / `decodeADCriticalVolumeMountPaths`:
  independent filesystem, space and bounded complete mount-path results.
- `readDiskLayoutMetadata` / `readADCriticalDiskLayout`:
  shared bounded native query and observation-only wrapper.
- `decodeADCriticalDiskLayout`: explicit AMD64 observation decoding,
  reusing the existing layout bounds and GUID decoder without changing
  `decodeLayout` or destination policy.
- `correlateADCriticalPartition`: exact partition intersection and
  duplicate/ambiguous match refusal.
- `buildADSystemStateCriticalVolumePlan`: scope-limited correlation,
  disk query cache and review-only state.

```mermaid
flowchart TD
    A[Existing writer and WSB file plan] --> B[Critical volume GUIDs]
    B --> C[Native filesystem space and mount paths]
    B --> D[Fresh single disk extent]
    E[Native Windows directory volume] --> F[Critical volume correlation]
    D --> G{Prior disk identity matches}
    G -->|Yes| H[Read-only disk layout]
    G -->|No| I[Review blocker]
    H --> J[Exact unique partition extent]
    J --> F
    C --> F
    I --> F
    F --> K[Coverage not established]
```

No raw disk reads, file extraction, BCD or boot-sector capture, snapshot
request, partition changes, or restore authorization are introduced by this
slice. A complete volume-level capture and boot/system recovery contract
remain outside this inventory observation.


## Read-only critical-volume VSS capability preflight

`guidon-ad vss-system-state-volume-preflight` runs the existing
critical-volume inventory once, within the same initialized VSS discovery
requester. This observes provider capability without selecting components,
defining a snapshot set, creating a snapshot or reading volume payload.

The preflight is deliberately limited to the WSB critical set (maximum 64,
the existing requester bound). Each queried exact canonical GUID must
correlate with both required ASR volume/disk identities and the unique
observed native partition geometry. Unmatched identities stay in the report
but do not reach the capability call. The report retains all previous
system-state blockers; no additional ASR disk or root becomes a source.

The existing AMD64 requester binding to
[IVssBackupComponents::IsVolumeSupported](https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-isvolumesupported)
is shared by discovery and capture. GUID_NULL asks whether any installed
provider supports the volume. It does not identify the eventual provider.
The one-use discovery object uses the
[default backup context](https://learn.microsoft.com/windows/win32/api/vss/ne-vss-vss_volume_snapshot_attributes).
A successful native result requires S_OK and an explicit 0 or 1 BOOL.
Unexpected HRESULTs or invalid output remain separately reported. No
automatic fallback to live file enumeration or raw volume reads is allowed
when support is absent or unavailable. This tightens the existing
requester's result validation but does not change its source-selection,
authorization, or capture semantics.

DC16's System Reserved critical volume remains a separate required coverage
item even though it has no drive letter and no ordinary source roots.
The OS volume has both ordinary file-selection and critical-volume coverage
requirements. Neither requirement prescribes a full volume image or
establishes a supported capture path. Support of individual volumes does
not establish that a coherent snapshot set can be created, that shadow
storage is available, that the backup is writer-consistent, or that it is
recoverable. Actual critical-volume/ASR capture and restoration semantics
require a separate reviewed implementation and native lab acceptance.

### Capability preflight data dictionary

| Field | Meaning |
| --- | --- |
| critical_volume_plan | Complete previously defined live writer/WSB/native partition observation |
| volumes[].volume_guid | Exact WSB critical volume identity; no drive-letter substitution |
| volumes[].identity_state | WSB/ASR/partition correlation or identity held |
| volumes[].capture_requirement | Ordinary file-selection plus critical-volume coverage, or critical-volume coverage outside ordinary roots |
| volumes[].support_state | Provider support observed, not observed, query failed, result invalid, or not queried because identity held |
| volumes[].support.hresult | Native unsigned 32-bit HRESULT, present only if the native call returned |
| volumes[].support.diagnostic | Nonpositive native result explanation; not a recovery result |
| volumes[].capture_path_state / capture_path_state | Not established, including when provider support is observed |
| provider_scope / provider_selection | GUID_NULL, default backup context; selection not performed |
| volumes_probed / supported_volumes / unsupported_volumes / unavailable_volumes / held_volumes | Exact critical-set accounting; probed equals supported + unsupported + unavailable, and total equals probed + held |
| critical_set_capability | All individual critical volumes support VSS, snapshot set unverified; otherwise capability not established |
| coverage_state / capture_state / authorization_state | Not established / not performed / not performed |
| blockers | Prior critical-volume and system-state blockers plus capability, capture-path and coherent snapshot-set gaps |

### Native capability preflight code map

- `DiscoverVSSComponentsWithVolumeSupport`: one metadata-only COM lifecycle;
  the internal reviewer supplies a bounded exact volume set before any
  capability call. No second COM security initialization is attempted.
- `queryVSSVolumeSupport`: shared existing native vtable slot, GUID_NULL,
  aligned argument storage and explicit result validation.
- `interpretVSSVolumeSupport`: preserve native HRESULT and separate
  unsupported, malformed and unavailable observations.
- `InspectADSystemStateVolumePreflight`: reuse existing critical-volume
  planner from the same writer inventory.
- `criticalVolumeSupportSources`: verify exact WSB identity, ASR correlation,
  extent/partition match and bounds; hold uncertain identities.
- `buildADSystemStateVolumePreflight`: exact result-to-volume reconciliation,
  distinct coverage requirements, retained blockers and no authority.
- `TestADVSSVolumeSupportInterpretation` and
  `TestADSystemStateVolumePreflight*`: native result interpretation,
  unlettered volume accounting, failures, held identities and mismatched
  result refusals. Native DC16 CLI observation remains a separate gate.

```mermaid
flowchart TD
    A[One initialized VSS Identify requester] --> B[Existing WSB and native partition plan]
    B --> C{Unique WSB ASR partition identity}
    C -->|No| D[Hold volume without capability query]
    C -->|Yes| E[IsVolumeSupported exact GUID]
    E --> F[Preserve support or native failure]
    D --> G[Review-only critical set accounting]
    F --> G
    G --> H[No snapshot set or capture approved]
```


## Isolated operator-driven no-writer critical-volume snapshot fixture

This laboratory test is separate from the production capture requester,
signed AD candidate, and every read-only discovery command.
`guidon-ad vss-system-state-snapshot-fixture` requires the explicit
`-confirm-no-writer-snapshot-test` flag, expected lab hostname, exactly two
expected canonical critical-volume GUID roots, and a new operator-selected
absolute local JSON evidence path. Never automate this on a production DC
or run it concurrently with another backup. The cooperative shared Guidon
capture mutex excludes concurrent Guidon operations, not other vendors.

The same live WSB/ASR/native partition planner must account for both
expected volumes with distinct matching extents, the OS volume in the
critical inventory, no unresolved ordinary source roots and no source
volume outside the critical inventory. No fallback to a subset is allowed.
The operator's current interactive token SID owns the existing shared
mutex; service tokens are refused. No privilege assignment is changed.

The initial VSS requester gathers Identify metadata only. On the same
locked COM apartment a second requester uses
[VSS_CTX_FILE_SHARE_BACKUP](https://learn.microsoft.com/windows/win32/api/vss/ne-vss-vss_snapshot_context):
nonpersistent, auto-release, without participating writers. Reuse the
existing exact GUID validation, IsVolumeSupported binding, set-definition
and mapping identity validation. Query support again in the actual
no-writer context. Record the two returned member IDs and common set ID
in a create-only, file-synchronized, closed operator evidence file
**before** DoSnapshotSet. This is not an admitted Job journal or a claim
of directory or crash durability. Preserve evidence on any failure.

DoSnapshotSet must report async completion before reading snapshot
properties by exact ID. Require both original GUID roots, exact matching
set and member IDs, distinct local shadow devices, member count two,
nonzero provider IDs, created state, and the NO_WRITERS attribute.
Refuse persistent, no-auto-release, accessible/exposed, imported or
transportable snapshots. The existing writer-coordinated mapping policy
continues to refuse NO_WRITERS. No shadow payload is opened.

Abort an incomplete definition/creation on the no-writers object on
failure, following the
[AbortBackup contract](https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-abortbackup).
Use existing exact-member cleanup (non-forced, matching original volume
and set), release the lab requester, and independently query the exact
IDs from a separate all-context requester. Cleanup never enumerates or
deletes arbitrary snapshots. A cleanup error or missing independent
absence observation prevents PASS, even if creation and mapping succeeded.
After async failure or process loss, absence is only a point-in-time
observation. Retain the evidence and reconcile before another attempt.

This fixture proves only that a native no-writer snapshot set was
observed and its owned members were absent after release. It does not
prove a writer-consistent AD snapshot set, boot recovery coverage,
system-state capture/compatibility, or restore eligibility. The production
capture policy and existing review blockers are unchanged; no component
selection, PrepareForBackup, BackupComplete, file extraction or restore.

### Snapshot fixture data dictionary

| Field | Meaning |
| --- | --- |
| state | Fixture not passed, or complete lab lifecycle pass |
| host / ownership_state | Observed lab host and cooperative host lock result |
| critical_volume_plan | Existing live critical set, volume/partition correlation and unchanged blockers |
| fixture.context | Explicit VSS_CTX_FILE_SHARE_BACKUP |
| fixture.stage | Last observed definition, creation or mapping milestone |
| fixture.defined | Exact pre-creation original GUID, set and member IDs; may be partial on definition failure |
| fixture.members | Confirmed original volume, set, snapshot, provider GUID and native attributes/state |
| fixture.cleanup_state | Result of owned snapshot cleanup calls |
| fixture.absence_state | Independent exact-ID absence observation after release, unverified, or not performed |
| fixture.writer_coordination_state / capture_state | Not performed |
| fixture.coverage_state / authorization_state | Not established / not performed |

### Snapshot fixture code map

- `RunADSystemStateSnapshotFixture`: expected host, interactive identity,
  cooperative mutex, exact critical-set review.
- `reviewADFixtureCriticalVolumes`: refuse scope change, held identities
  and incomplete correlation.
- `RunADNoWriterSnapshotFixture`: separate no-writers requester inside
  the initialized Identify apartment.
- `defineNativeSnapshotSet`: shared capability and exact member definition;
  no PrepareForBackup or actual creation.
- `recordLabSnapshotIDs`: create-only pre-creation operator evidence.
- `runADNoWriterFixture`: bounded lifecycle, partial failures, abort,
  exact-owned cleanup and independent absence gate.
- `validateADNoWriterFixtureMembers` / `validateADNoWriterAttributes`:
  no-writers mapping validation separate from the production policy.
- `openADContextRequester` / `VerifyADHistoricalSnapshotAbsence`:
  shared context-specific requester and independent exact-ID query.
- `TestADNoWriterSnapshotFixture*`, `TestADSystemStateSnapshotFixtureSources`,
  `TestADSnapshotFixtureEvidence`: injected lifecycle, refusal and evidence
  custody tests; none creates a snapshot.

```mermaid
flowchart TD
    A[Explicit lab host and two volume GUIDs] --> B[Shared host mutex and live identity review]
    B --> C[Separate no-writer requester]
    C --> D[Recheck support and define exact set]
    D --> E[Create-only synchronized ID evidence]
    E --> F[DoSnapshotSet and validate member properties]
    D --> G[Failure or completion cleanup]
    E --> G
    F --> G
    G --> H[Release then independent exact-ID absence query]
    H --> I[Lab result only - no AD capture authority]
```

## System-state candidate capture-scope review

The read-only `guidon-ad vss-system-state-capture-scope` command reuses
a single native writer inventory and the WSB/ASR/partition/VSS capability
review. It models component-mode selection before any requester operation
can be admitted. The successful two-volume no-writer fixture is independent
evidence of snapshot lifecycle only; it did not coordinate writers.

- Required ordinary components seed the candidate; the not-system-state
  flag is not a global file-exclusion rule.
- A required nonselectable component requires its nearest selectable
  ancestor, or mandatory writer-level inclusion. Selected ancestors include
  descendants. Unrequested inclusions and dependencies outside the candidate
  are blockers, never silent authorization.
- ASR root, BCD and exact critical volume/disk entries are metadata
  candidates. Other observed disks are metadata candidates only, with
  restore-exclusion review required; noncritical ASR volume entries are
  held pending explicit scope review. No ASR entry authorizes a raw read
  or partition mutation.
- BCD declarations require separate file coverage in addition to ASR
  metadata. Observe exact declared roots only; missing roots, noncritical
  mappings, alternate locations and incomplete declaration shape remain
  review gates. No live data fallback.
- FULL backup/snapshot mask bits and created-during-backup are observations,
  not permission to choose a VSS backup type, omit files, or read live data.
  The existing AD-core signed policy stays unchanged.
- Retain the entire exclusion inventory, explicit licensing/DRM holds,
  critical volume requirements, and all previous blockers. Neither
  per-volume support nor candidate closure is system-state coverage.

References: [component selectability](https://learn.microsoft.com/windows/win32/vss/working-with-selectability-for-backup),
[ASR](https://learn.microsoft.com/windows/win32/vss/using-vss-automated-system-recovery-for-disaster-recovery),
[system-state files](https://learn.microsoft.com/windows/win32/vss/locating-additional-system-files),
[backup type mask](https://learn.microsoft.com/windows/win32/api/vswriter/ne-vswriter-vss_file_spec_backup_type).

| Field | Interpretation |
| --- | --- |
| components[].ref | Exact writer class, instance, logical path and component name |
| components[].candidate_wanted / flag_required | Candidate requirement vs native system-state flag rule |
| components[].inclusion / ancestor | Modeled explicit, implicit or not-selected disposition |
| component_counts.unrequested_inclusions | Mandatory or implicit inclusions outside the candidate |
| dependencies[].scope_state | Included target, unresolved, or outside candidate |
| declarations[].index | Zero-based index in file_plan.declarations |
| declarations[].disposition / mask_state | Review role and observed FULL-mask interpretation |
| bcd_roots | Bounded metadata-only root observations, separate from ordinary file plan |
| volume_preflight | Exact preflight from the same native inventory |
| coverage_state / capture_state / authorization_state | Not established / not performed / not performed |

### Capture-scope code map

- `ClassifyVSSWriterComponentSelection`: shared exact hierarchy closure
  with unchanged all-component AD-core behavior.
- `inspectADSystemStateFileAndCriticalPlan`: shared file and critical census.
- `InspectADSystemStateCaptureScope`: native read-only entry point.
- `buildADSystemStateCaptureScope`: requirement and inclusion accounting,
  cross-scope dependencies, exact declaration dispositions and BCD root review.
- `interpretADSystemStateFullMask`: bounded native mask interpretation.
- `TestVSSWriterComponentScope`, `TestADSystemStateCaptureScope` and
  `TestADSystemStateFullMask`: hierarchy, dependencies, held volumes,
  forced inclusions, BCD roots, masks and non-authorizing policy fixtures.

```mermaid
flowchart TD
    A[Single writer and critical volume census] --> B[Required component candidate]
    A --> C[Exact critical VSS capability]
    B --> D[Mandatory and implicit inclusion closure]
    D --> E[Dependency and scope conflict review]
    A --> F[All file and exclusion declarations]
    F --> G[Declaration roles, backup masks, BCD root review]
    C --> H[Non-authorizing review report]
    E --> H
    G --> H
```

## Code map

- ad_restore_range.go: verified random access to encrypted object ranges.
- ad_restore_preflight_windows.go: read-only tree, stream and junction census.
- ad_restore_junction_metadata_windows.go: bounded security/reparse parsing.
- ad_system_state_plan_windows.go: read-only system-state writer and critical-volume gap report.
- ad_system_state_file_plan_windows.go: declaration, exclusion, root and mount-boundary gap report.
- ad_system_state_critical_volumes_windows.go: critical volume and disk/partition gap report.
- ad_critical_volume_metadata_windows.go and ad_critical_disk_layout_windows.go: bounded native storage metadata.
- ad/vss_saved_bstr_windows.go: typed saved-document BSTR allocation, bounded wipe and release.
- ad/ntds_expiration_windows.go: bounded observed-grammar interpretation.
- ad_restore_requester_review_windows.go: matched requester evidence and inferred expiration review.
- ad_restore_stage_plan_windows.go and ad_restore_stage_windows.go: ordered
  native staging; unresolved private links block complete execution.

No change to live DC16, capture scope, signed profile, writer completion or
package eligibility is made by this document.
