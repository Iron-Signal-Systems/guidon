# Local Windows capture — worker preflight

The first separate worker executable exposes only a read-only preflight.
It is not a service and cannot start or stop a backup. This slice prepares
the supported native Windows Server Backup interface:

    wbadmin start backup -backupTarget:<validated drive> -allCritical -systemState -vssCopy -quiet

Microsoft documents this command for Windows Server 2016 through 2025.
The typed argument constructor deliberately excludes arbitrary switches,
credentials, shell invocation, noVerify, deletion, and restore operations.
It is not wired to an executable process yet. The gMSA service identity,
authorization, exclusive destination ownership and native progress/catalog
observation must be established before enabling capture. The standalone
profile remains a draft; centralized and recovery authority contracts
are unchanged.

Preflight accepts an explicit fixed NTFS drive and minimum available bytes.
Native Win32 volume GUID, disk extent and capacity observations are used.
Only single-extent volumes are supported in the first slice. It rejects
existing root entries except Windows-created protected directories and
rejects destinations sharing any observed source disk. It observes Windows,
NTDS and SYSVOL locations but does not claim complete boot/critical-volume
coverage, future free space, exclusive ownership, encryption, durability,
or recovery readiness. The native backup mechanism must still establish
actual critical volumes; destination identity and freshness must be rechecked
at execution. Do not reuse the operator's existing fallback backup drive.

Initial acceptance: run preflight against the system disk and the existing
fallback backup volume; both must refuse. Use a separately provisioned fresh
test disk for positive preflight. Verify all observed identities against
native storage tools. No changes to the existing backup, no destructive
operations, and no capture until the protected worker boundary is implemented.

References:
- https://learn.microsoft.com/windows-server/administration/windows-commands/wbadmin-start-backup
- https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getvolumenameforvolumemountpointw
- https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getvolumepathnamew
- https://learn.microsoft.com/windows/win32/api/winioctl/ni-winioctl-ioctl_volume_get_volume_disk_extents
