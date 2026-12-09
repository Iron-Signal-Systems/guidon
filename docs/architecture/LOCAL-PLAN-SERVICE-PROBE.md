# Local plan service probe — Server Core

The fixed GuidonRecoveryPlanProbe service exercises actual worker gMSA
identity, SeBackupPrivilege presence, source-volume resolution, disk layouts,
WSB critical volume query and exact destination GUID binding. It never
starts a backup, modifies the destination, or creates a capture claim.
A successful result requires reporting a bounded JSON summary via the
native Application event API; service-specific code 1 indicates validation
failure, 3 indicates failure reporting the error. The probe remains one-shot.

Install-plan-probe uses native OpenSCManagerW/CreateServiceW with actual NULL
optional arguments, including the managed account password. It resolves the
qualified account SID and verifies the directory gMSA class and SAM name.
The installer must execute from the staged Program Files Guidon Probe
executable and rejects reparse points in its path. The operator must
independently verify protected ACLs and binary hash before registration;
the initial installer does not establish trusted installation provenance or
validate full ACL security. It never creates users, grants privileges,
overwrites an existing service, starts a service or exposes arbitrary
binary/command registration. The previously accepted identity probe is
unchanged. Use manual start and no automatic restart.

The new probe does not prove destination ownership, complete capture
authorization, replay protection, crash durability, catalog validation,
or recovery success. Event messages are observations, not durable operation
records. Plan provider property names and disk-layout ABI require lab
acceptance under the actual gMSA before any capture can be enabled.

Reference: https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-createservicew

Match positive event JSON started_utc, observed_utc and process_id to the
fresh SCM start and its PID. A stale stopped service with zero exit codes
or an earlier success event is not a successful new probe.
