# Local capture disk layout safety

Read-only preflight now inspects disk partition layouts through
IOCTL_DISK_GET_DRIVE_LAYOUT_EX and checks the exact destination volume disk
extent. Initial destination profile is a dedicated GPT disk with one basic
data partition and at most one Microsoft Reserved partition. Reject EFI,
recovery, active MBR, dynamic or unrecognized destination layouts. Report
MBR active partition and GPT type observations on known source disks,
including unlettered partitions. These are native layout facts, not proof
of the running boot-manager location or the full critical volume set.

The Windows Server Backup supported Get-WBVolume -CriticalVolumes cmdlet
can independently enumerate the backup provider's critical volumes on the
lab target. The worker does not invoke PowerShell. Until trusted critical
volume binding and custody are implemented, capture remains disabled.
The supported wbadmin backupTarget parameter accepts a volume GUID path;
the dormant adapter now passes the validated GUID instead of a drive
letter to reduce drive-letter remapping risk. This does not replace
exclusive custody or protection against privileged storage changes.

Reference:
https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-drive_layout_information_ex
https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-partition_information_ex
https://learn.microsoft.com/powershell/module/windowsserverbackup/get-wbvolume
https://learn.microsoft.com/windows-server/administration/windows-commands/wbadmin-start-backup

Native SCM installation must use true NULL optional arguments and a NULL
gMSA password, following the successful Server Core probe registration.
The permanent native Go installer remains a separate pending component.
