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
