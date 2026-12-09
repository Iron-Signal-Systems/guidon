# Dormant local native capture integration

The package-private runStagedCaptureDraft integrates service token, staged
policy, pinned trust, source plan and reconciliation with exclusive native
registry operation and disk reservation. Re-read signed artifacts and pin
before acquiring custody. Check ACLs on the actual reservation parent
handles. Re-observe the complete capture plan after reserving and compare
the signed digest and expiry before invoking the fixed wbadmin adapter.
No public service or CLI call reaches this function.

Persist start intent before process.Start; if start fails, record observed
failure. Persist PID on successful launch. If persistence fails after
launch, still wait for the native process once; do not automatically
cancel, retry or advance the stage. Record known native exit only with
matching PID. Indeterminate exit or persistence failures remain held.
Exit zero is catalog-unverified, never accepted. The operation and disk
claims survive all outcomes; close releases only the registry handle.

Explicit AD sources use GUID-based -include; -allCritical adds native
system-critical volumes; -systemState and -vssCopy preserve the selected
local profile. Microsoft reference:
https://learn.microsoft.com/windows-server/administration/windows-commands/wbadmin-start-backup

The integration is deliberately dormant. External backup ownership and
scheduling exclusion, protected service activation, native provider and ACL
tests, crash tests, catalog/version binding and independent backup integrity
remain open. Registry claims are host-local, not OS-wide volume locks.
No claim of complete authorization, successful capture or recovery.
