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

## Code map

- ad_restore_range.go: verified random access to encrypted object ranges.
- ad_restore_preflight_windows.go: read-only tree, stream and junction census.
- ad_restore_junction_metadata_windows.go: bounded security/reparse parsing.
- ad_restore_stage_plan_windows.go and ad_restore_stage_windows.go: ordered
  native staging; unresolved private links block complete execution.

No change to live DC16, capture scope, signed profile, writer completion or
package eligibility is made by this document.
