# AD-specific recovery discovery — initial native VSS inventory

## Development direction

The December 10 DC16 full-server capture was restored manually on December
11 to isolated Proxmox VM 102 from a reconstructed backup disk. Windows
Server Core booted, administrative sign-in succeeded, and NTDS, DNS, DFSR,
KDC, Netlogon and ADWS were observed running. Get-ADDomain against localhost
failed with "Server instance not found on the given port." No active network
adapter was present. Directory identity, SYSVOL, DNS, authentication and full
forest recovery acceptance were not established. The operator elected to park
further general Windows recovery testing and proceed with AD-specific work.

The independently hashed archive remains on C220 cold storage under a held
read-only ZFS dataset. VM 102 must remain isolated from the live DC16.
No general OS capture, backend deployment or further restore is part of this
slice. A clean-OS, identity-preserving AD and directory services recovery
path is the objective; direct cross-version restore is not established.

## Native read-only discovery

Run an elevated one-shot `guidon-ad.exe vss-writers` on the live lab DC when
there is no active backup. The native VSS requester initializes COM on a
locked thread, gathers writer metadata, waits and queries completion,
enumerates returned writer instances, and reports identity, component counts,
file-set counts and backup schema. It frees metadata and releases interfaces.
No backup preparation, snapshot creation, file capture, registry export or
restore is performed. The VSS service may start and writers receive Identify.

Output is observation only. The presence of a writer does not prove health,
complete file coverage or restore compatibility. Missing writers may have
failed Identify. No raw writer XML, secret contents or recovery keys are logged.

Microsoft documentation:
- https://learn.microsoft.com/windows/win32/vss/overview-of-backup-initialization
- https://learn.microsoft.com/windows/win32/vss/security-considerations-for-requestors
- https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-getwritermetadata
- https://learn.microsoft.com/windows/win32/api/vss/nf-vss-ivssasync-querystatus

## Next boundaries

1. Native DC16 inventory acceptance and comparison with installed roles.
2. Enumerate actual component descriptors, database/log file sets, exclusions,
   dependencies and restore methods. Resolve physical volumes dynamically.
3. Define signed AD-specific capture scope and prove coordinated consistency;
   maintain the existing privileged gMSA worker and recovery authority.
4. Define protected portable recovery set, including encrypted sensitive
   material and independent key custody. Establish supported first-DC
   bootstrap and subsequent clean-server replication; no arbitrary NTDS
   transplant or claim of cross-version support.
5. Validate original forest identity, AD DS, DNS, SYSVOL, NETLOGON, DFSR,
   authentication, GPO, service accounts and applicable directory services.

No destructive operation is authorized by this inventory.

## Detailed metadata observation

`guidon-ad.exe vss-components` uses the same one-shot requester but enumerates
all returned writers' base-interface component hierarchies, selection flags,
database and log file sets, file groups, writer exclusions, alternate mappings,
declared dependencies, and restore methods. It retains raw native flags,
does not execute writer-provided procedures, and does not expand or read the
filesystem paths. Per-request bounds limit total records and string units;
a native failure or limit exhaustion rejects the detailed observation rather
than publishing partial metadata as complete.

This slice does not enumerate extended snapshot exclusions, resolve dependencies,
validate actual file coverage, gather writer health, or select components for
capture. It does not establish that a writer can restore on a different OS.
The Windows SDK structure layout is checked on amd64; other ABI targets
are refused for component inspection. The JSON is administrative metadata and
should be handled locally with restricted access.

References:
- https://learn.microsoft.com/windows/win32/api/vsbackup/ns-vsbackup-vss_componentinfo
- https://learn.microsoft.com/windows/win32/vss/writer-metadata-document-contents
- https://learn.microsoft.com/windows/win32/vss/dependencies-between-components-managed-by-different-writers
- https://learn.microsoft.com/windows/win32/vss/setting-vss-restore-methods

## Dependency and root-volume observation

`guidon-ad.exe vss-scope` gathers detailed metadata once, indexes every
observed component by writer class and component path/name, preserves the
source instance identity, and records each declared dependency as uniquely
observed, missing, or ambiguous. It does not infer implicit parent/child
selection or select a capture scope.

For writer includes and component file sets, the command expands environment
variables, opens the declared local source root for metadata only, follows
mount points/junctions, and obtains the final volume GUID using the existing
native resolver. Exact duplicate declarations are observed once. Missing or
inaccessible roots retain explicit diagnostics; they are never treated as
covered. A 4096 unique-root bound limits this discovery. Writer exclusions,
alternate locations and restore mappings remain in the underlying inventory;
they are not interpreted as source coverage. Recursive trees can cross
additional volume boundaries, which this root lookup does not establish.
No paths are hardcoded. This command can report unrelated system writers;
it is evidence for AD-specific selection, not a prescription to back them up.

The remaining capture-planning gates include selected component closure
(including implicit hierarchy and cycles), extended snapshot exclusions,
alternate source semantics, recursive mount-point coverage, source and
destination identity, writer status, signed capture scope and recovery
compatibility. No backup or restore operation is authorized.

## AD core selection candidate

`guidon-ad.exe vss-ad-selection` is an observational planning step.
The initial DFSR-based SYSVOL profile seeds the NTDS, DFS Replication and
Registry writer classes by stable writer IDs, requires exactly one observed
instance of each, and includes the entire component set of each participating
writer. Declared dependencies extend participation transitively; missing or
ambiguous dependencies block the candidate. A bounded monotonic writer queue
handles dependency cycles without recursively traversing them forever. Logical
component paths distinguish explicit candidates and descendants implicitly
included through the outermost selectable ancestor. No AddComponent is called.

Whole-writer selection is deliberately conservative, not minimal. DFSR may
include replicated folders unrelated to SYSVOL. Registry writer metadata
does not authorize a wholesale registry transplant. DNS non-directory zones,
server settings, security dependencies, writer exclusions, actual file and
volume coverage, writer health, restore compatibility and exact authorization
remain independent gates. This candidate is not a supported Microsoft
AD-only recovery procedure. Microsoft documents system-state backup/restore
for its NTDS writer; any alternative first-DC recovery needs its own evidence.
Other role-specific writers (e.g. CA, DHCP, NPS) require service-aware policy.
No backup or restore execution is enabled.

References:
- https://learn.microsoft.com/windows/win32/vss/in-box-vss-writers
- https://learn.microsoft.com/windows/win32/vss/working-with-selectability-for-backup
- https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-addcomponent

## Selected AD scope evidence

`guidon-ad.exe vss-ad-plan` correlates the selected writer declarations with
independent native AD recovery metadata. It verifies local host/domain/forest
identity and OS build agreement, resolves only selected writer source roots,
retains all selected writer metadata (including exclusions and alternate
mappings), and compares the configured NTDS database/log/working paths and
DFSR SYSVOL and share roots with same-writer root declarations. Comparison
uses native volume GUIDs and exact segment boundaries; no wildcard or
exclusion matching is claimed. Missing roots and unrelated configured paths
are explicit blockers. The independent observations are not atomic.

The SHA-256 evidence digest binds the exact versioned projection, including
writer instances and native ordering, excluding timestamps and diagnostic
text. It is deterministic for the same projection, not a stable authorization
digest across writer restarts or metadata reorderings. No execution consumes
it. It cannot authorize capture. DNS directory partition observations are
not DNS server configuration coverage. Extended VSS snapshot exclusions,
recursive mount coverage, exact files, security/registry and DNS service
requirements, writer health, destination safety, encryption and independent
authority remain outstanding. No capture or restoration occurs.

## Extended snapshot exclusions and mounted-folder boundaries

Detailed discovery now queries the native IVssExamineWriterMetadataEx2
interface for each observed writer. E_NOINTERFACE is explicit unavailable
evidence, not a zero-exclusion assertion. Other native failures reject the
observation. Snapshot exclusion descriptors retain path, filespec and
recursion, not invented backup masks or alternate locations. The AD candidate
retains these declarations from every observed writer, including unselected
writers; unavailable exclusion metadata blocks the candidate. The evidence
digest covers these fields. This does not prove every installed writer was
observed, or implement exclusion matching against actual files.

`guidon-ad.exe vss-ad-boundaries` additionally enumerates registered mounted
folders on each distinct selected recursive-root volume, using native volume
mount APIs. It reports potential crossings by directory-segment boundary,
including unresolved target volume identities. A crossing requires review;
it is not automatically selected or traversed. Enumeration failures remain
explicit. No observed registered crossing does not establish that ordinary
junctions, symbolic links, other reparse points, or changes during capture
are absent. The observations are bounded and non-atomic; coverage remains
unestablished. Actual file matching, alternate sources, writer state,
destination and independent authorization remain separate requirements.

References:
- https://learn.microsoft.com/windows/win32/api/vsbackup/nl-vsbackup-ivssexaminewritermetadataex2
- https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findfirstvolumemountpointw
- https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findnextvolumemountpointw

## Bounded live file-set preview

`guidon-ad.exe vss-ad-files` extends the scope and mounted-folder evidence
with actual live name matches. It uses Windows FindFirstFile/FindNextFile
semantics, caches repeated directory/specification queries, bounds entries,
queries, recursion, exclusion checks and elapsed work, and retains a separate
match per owning declaration. It lists metadata only; no file contents,
hashes, alternate streams, ACLs or secret data are read. Directory and file
reparse entries are not followed when observed; registered crossings and
other unresolved boundaries remain review requirements. Native leaf directory
opens refuse reparse points. Live ancestor replacement races are not ruled
out; this code is not a secure snapshot traversal.

Writer exclusions are evaluated against their own declarations and snapshot
exclusions across all observed writers. The preview preserves matches and
potential conflicts rather than silently deleting entries. Unresolved
exclusion roots, alternate source semantics, path case ambiguity and native
query errors require review. The command can be incomplete, including when
a budget is exhausted. No result claims capture completeness. The eventual
authoritative file list must be generated from a coordinated VSS shadow
copy and also account for registry exclusion policy, NTFS metadata,
alternate sources, links and security. No capture is authorized.

References:
- https://learn.microsoft.com/windows/win32/vss/generating-a-backup-set
- https://learn.microsoft.com/windows/win32/api/vswriter/nf-vswriter-ivsscreatewritermetadata-addexcludefiles
- https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findfirstfilew

## Directory services configuration requirements

`guidon-ad.exe ad-services` observes local SCM state for NTDS, DNS, DFSR,
KDC, Netlogon, ADWS and W32Time. It also inventories CA, DHCP and NPS service
presence without authorizing their capture. Local registry configuration key
access is checked without reading values or exporting hives. Missing keys
are distinct from access errors, and service startup is not proof of health.

For DNS, a fixed bounded read-only query uses Microsoft's documented
DnsServer management provider through the system Windows PowerShell
executable and explicitly selected system module. This is an intentional
provider boundary, not parsing localized CLI text or exposing a generic
PowerShell runner. It observes zone type, directory integration, reverse
lookup, auto-creation, optional zone-file declaration, forwarder ordering,
root-hint fallback and recursion. It identifies non-directory zone data
and conditional forwarder configuration as separate recovery needs. No DNS
records, private key material, credentials, security hives or backup data
are exported. An absent DNS role requires external dependency validation.
Provider errors are explicit blockers. Output is bounded to 64 KiB and
must not be treated as complete if that limit is exceeded.

The initial service scope is separate from general Windows OS capture.
This inventory does not establish complete DNS server settings, DNS record
coverage, DNSSEC key recovery, security-state portability, registry capture
or cross-version first-DC recovery. CA, DHCP and NPS require separately
engineered role-aware profiles. No restore authorization or execution occurs.

References:
- https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex
- https://learn.microsoft.com/powershell/module/dnsserver/get-dnsserverzone
- https://learn.microsoft.com/powershell/module/dnsserver/get-dnsserverforwarder
- https://learn.microsoft.com/powershell/module/dnsserver/get-dnsserverrecursion

## Consolidated capture contract

See [Dedicated local AD capture contract v1](../contracts/AD-LOCAL-CAPTURE-CONTRACT-V1-DRAFT.md). The command `ad-capture-contract` consolidates the existing preview and service evidence and is always execution-blocked. Optional storage checks do not authorize a capture.

## Native DC16 consolidated discovery — 2026-12-13

Operator-reported elevated execution of `guidon-ad.exe ad-capture-contract`
built from c72e8aa78689fba1ddd95f17ae2934940f6d348f, whose Windows CI
run 49104600664 completed successfully.

- Host DC16, Windows build 14393, primary domain controller, iss.local.
- Domain GUID d0cf5e8e-48c6-4ede-9e21-360fce9a41f2 matches earlier discovery.
- Run started 11:59:48.9056535 UTC, duration 20.700238 seconds.
- Registry, NTDS and DFS Replication service writers each declared one component.
- All seven core services reported running. CA, DHCP and NPS not installed.
- Ten DNS zones: seven directory-integrated and three non-directory reverse zones.
- All six configured AD paths correlated with related writer roots.
- No reported scope or service blockers. 22 live file matches.
- Three live preview issues, all recursive reparse boundaries under SYSVOL:
  domain/DfsrPrivate, staging areas/iss.local, sysvol/iss.local.
  The preview correctly did not intentionally traverse these boundaries.
  Their targets, exclusion semantics and preservation requirements remain
  unverified; no general exception for SYSVOL or junctions is authorized.
- Contract state capture_execution_blocked; authorization and capture
  not_performed. No destination requested.
- Operator-reported report: C:/Guidon-Test/ad-capture-contract.json,
  72728 bytes, SHA256
  C53879459EA68A1AB0EED93C011A6F0C1E8F729CE15AAA94C5DA85386C721E48.

Native discovery execution accepted; live preview coverage remains blocked.
This record is based on console output, not independent inspection of the
complete report. Next inspect the three reparse descriptors and correlate
their targets with existing selected roots, actual matches and exclusions.
Do not rerun the full discovery or modify junctions merely to collect this
evidence. No snapshot, capture, restore or complete recovery acceptance
was performed.

## DC16 SYSVOL junction inspection

Operator's follow-up on 2026-12-13 confirmed 13 writer file declarations
and 22 ordinary matches: nine registry files, four NTDS files and nine
SYSVOL policy files. All three reparse boundaries had tag A0000003
(mount-point format). The SYSVOL domain alias points to the configured
domain tree; the staging alias points to the staging/domain tree. The
DfsrPrivate junction points outside the declared SYSVOL tree to DFSR
private state in System Volume Information. No registered volume crossing
was observed. None of the links is permission to traverse the target.

The consolidated preview now reads mount-point descriptors with
FSCTL_GET_REPARSE_POINT on a no-follow leaf handle, checks the bounded
UTF-16 name ranges, and distinguishes the substitute name from the print
name. It correlates the two alias candidates with the observed DFSR
declaration, configured subscription and domain name. The private-link
classification recognizes its position only, not the safety or necessity
of its target. Unknown namespaces, malformed descriptors, and other tags
remain explicit review requirements. No target is opened by this new
observer, no existing preview issue is cleared, no raw file contents are
read, and no links are changed. Native ancestor races remain possible.
Authoritative reparse metadata, ACLs, directory entries, target identity,
restore policy and DFSR writer semantics still require validation on the
coordinated recovery path. No backup is authorized.

## Directory and NTFS metadata preview

The existing file preview retains visited ordinary directory paths per
writer declaration, even when no ordinary file matches in an individual
directory. It does not authorize restoration of every visited directory.
`guidon-ad.exe ad-metadata-preview` adds a separately requested bounded
per-object metadata pass over unique exact paths (ordinary directories,
files and observed reparse objects). It records native attributes, volume
serial/file index, link count, original FILETIME values, size, a digest of
the owner/group/DACL security descriptor projection, and stream names and
sizes. Reparse leaf handles do not follow the target; reparse stream
enumeration is intentionally withheld. File contents and stream contents
are not read. No additional privilege is enabled. Inaccessible protected
objects remain review items. Directory traversal and object metadata are
non-atomic live evidence, not an authorization boundary.

These observations do not preserve the actual descriptors or streams.
Authoritative snapshot capture must preserve raw security descriptors
including SACL where authorized, all relevant streams, EA and reparse
payloads, directory entries and hard-link relationships, and validate their
restore semantics. Do not deduplicate by file index alone across volumes,
do not infer completeness from a digest, and do not transplant security
state onto a clean OS without validated recovery compatibility.
Synthetic Windows tests exercise a temporary ordinary file, named stream,
and empty directory. No backup or restore is enabled.
