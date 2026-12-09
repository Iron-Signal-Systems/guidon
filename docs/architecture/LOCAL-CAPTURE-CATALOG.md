# Native target catalog observation

Read-only catalog verb queries the local machine's specific target through
New-WBBackupTarget and Get-WBBackupSet. Destination letter is checked against
the expected volume GUID before and after query. No backup, mount, restore
or catalog repair is performed. Fixed provider script, bounded structured
output and timeout; actual WBBackupSet property shapes and volume inventory
must be established on Server 2016 Core. Native catalog may not expose every
critical volume in its Volume property; missing identities fail rather than
being inferred. The read-only verb can inspect the existing manual safety
backup without requiring an empty destination.

The dormant integration requires recorded native exit zero and exactly one
catalog set on the previously fresh reserved disk; never choose the newest
of ambiguous sets. Preserve backup-set ID, snapshot ID, version ID, UTC
backup time, recovery types, VSS option and exact volume coverage. Require
Volumes, SystemState, BareMetalRecovery, VssCopyBackup and exact expected
GUID set. Allow minute rounding at start only. Store bounded catalog evidence
under the held operation with native registry flush. Oversize evidence fails
closed. Reconciliation checks evidence binding but retains the conservative
native exit-zero hold; no integrity acceptance or release. Target query uses
drive identity checks, not atomic mount exclusion. External WSB ownership
and native catalog semantics remain activation gates. The catalog is not
proof of independent byte integrity or successful restoration.

References:
https://learn.microsoft.com/powershell/module/windowsserverbackup/get-wbbackupset
https://learn.microsoft.com/powershell/module/windowsserverbackup/new-wbbackuptarget
https://learn.microsoft.com/windows-server/administration/windows-commands/wbadmin-get-versions
