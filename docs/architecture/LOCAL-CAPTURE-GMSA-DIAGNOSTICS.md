# gMSA plan permission diagnostics

DC16 native administrator plan and ownership checks passed. The actual
gMSA plan service started and passed its identity gate, then returned
Access is denied during plan construction. The exact native call is not
yet established. Preserve API/stage context and emit a bounded secondary
diagnostic record on ordinary plan failure. Probe destination GUID,
root listing, volume metadata, raw extent, disk layout, AD topology,
recovery metadata, Windows path and WSB provider independently. No added
privilege, ACL modification, impersonation or backup operation.
A diagnostic pass does not override the original plan failure. Query
Application log by time and filter ProviderName afterward; the unregistered
classic source is not reliably usable in a Get-WinEvent provider filter.

## DC16 result and provisioning

On 2026-12-09 the independent probe passed nine of ten checks. The
specific failure was RegOpenKeyEx with KEY_QUERY_VALUE on NTDS Parameters
while reading the DSA Database file configuration. All tested disk,
volume, topology and WSB interfaces passed. Use the explicit administrative
Grant-GuidonNTDSPathRead.ps1 provisioning script on the intended DC.
It validates the exact installed gMSA SID, refuses unexpected existing
worker ACEs, and adds a non-inherited QueryValues allow ACE only on
HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters. This grants
query access to values in that key, not just the three values Guidon uses;
Windows does not support per-value ACLs. It does not grant write, subkey
inheritance, ownership, or administrative group membership. Existing ACL
entries remain in place; run during a coordinated provisioning window.
Effective rights and group-derived permissions are separate from this
explicit ACE. The service must independently revalidate the full plan.
Native path resolution of NTDS files is still untested under the gMSA
because the original plan stopped at registry access. No capture enabled.

The DC16 PowerShell registry provider Get-Acl reported the existing key
as missing. Native reg query and explicit 64-bit .NET RegistryKey opens
with QueryValues, ReadPermissions and ChangePermissions each succeeded.
Provisioning now uses that interface with only the requested ACL section,
separate read and change handles, a DACL comparison before modification
and fresh readback. No key creation or ownership change. This is not an
atomic compare-and-set; coordinate with other administrators. The ACL
write itself and the subsequent gMSA plan still require native acceptance.

DC16 subsequently opened the read/change security handle and read its DACL,
but SetAccessControl rejected the managed read-only handle. Use
RegistryKeyPermissionCheck.ReadWriteSubTree for the administrative DACL
write handle only, preserving the explicit ReadPermissions | ChangePermissions
native mask. Readback uses a separate read-only handle. No broader worker
rights, registry value writes, or ownership changes. Native write retest pending.

## Source metadata privilege

DC16 native ACL provisioning passed with an explicit non-inherited
QueryValues ACE. The next gMSA probe passed all ten independent checks,
but the complete plan failed opening the configured NTDS database for
metadata. Do not grant direct NTFS read permissions or modify NTDS ACLs.
The worker first attempts ordinary zero-access metadata resolution; only
ERROR_ACCESS_DENIED triggers a retry on a dedicated locked OS thread
with a temporary impersonation token of its own process identity.
Enable only the already assigned SeBackupPrivilege and require both a
successful AdjustTokenPrivileges return and ERROR_SUCCESS. Retry with
FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS and shared existing
file open; query the resolved volume/path, never read file data. Revert
and discard the thread; any failure refuses the plan. No SeRestorePrivilege,
primary token changes, subprocess launch in the scope, or ACL changes.
This remains a native acceptance candidate: existing privilege presence
was confirmed, but the scoped retry must be validated on DC16.
