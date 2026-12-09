# Required volume plan and catalog coverage

The new read-only plan command obtains the normal source preflight and queries
the supported WindowsServerBackup Get-WBVolume -CriticalVolumes cmdlet.
There is no documented equivalent direct WSB critical-list Win32 API
identified for this implementation. This is a narrow exception to the native
API preference: invoke only a fixed read-only command with absolute Windows
PowerShell executable and system module paths, no profiles, no user script
or arguments, bounded output, a two-minute timeout and strict volume-ID
validation. No localized display strings are parsed. WBVolume.MountPoint is
a provider GUID-path property (not MountPath) that requires native validation on each supported OS;
missing or unexpected representation fails rather than falling back to drive
letters. No general PowerShell execution surface.

Every provider volume is mapped independently to its physical disk using
native IOCTL. The critical set may include unlettered EFI/non-NTFS volumes;
do not impose destination NTFS requirements on those source volumes.
Merge explicit AD sources with the provider critical list by canonical volume
GUID and preserve both inclusion reasons. Reject empty critical inventories,
unknown/malformed identities, inconsistent disk mappings and any destination
sharing a required physical disk. The plan remains observational and does
not authorize capture or prove a stable source set across time.

The catalog comparator checks exact expected and observed volume GUID sets,
reports missing/unexpected volumes, and rejects duplicate/invalid identities.
It is not yet connected to a native catalog query or publication gate.
Do not infer backup correctness, consistency, integrity or restorability
from this comparison. Nested mount inventory, exact policy binding,
destination custody, replay protection and worker activation remain open.

References:
- https://learn.microsoft.com/powershell/module/windowsserverbackup/get-wbvolume
- https://learn.microsoft.com/powershell/module/windowsserverbackup/get-wbbackupset

Acceptance: compare plan on DC16 with Get-WBVolume -CriticalVolumes and
native disk inventory. Expected C: plus the unlettered system partition if
the provider reports it; preserve the actual provider result rather than
hardcoding these volumes. Test separately under the gMSA before activation.
