# Local worker identity and capture adapter

The temporary one-shot SCM service GuidonRecoveryWorkerProbe checks the
configured account SID against the actual process token, enabled SERVICE
group, exact directory gMSA class and SID, and SeBackupPrivilege presence.
Presence is not privilege enablement or proof of backup authorization.
The probe cannot perform backup or restore. Success is indicated by stopped
service with zero service-specific exit code; failure uses code 1 and
attempts an Application event. SCM start/logon failures remain separate.

Use a dedicated host-scoped test gMSA. Grant log-on-as-service through
appropriate DC policy without replacing other assignments. Backup Operators
on a DC is highly privileged and must be explicitly approved. No automatic
account creation or privilege elevation. No Domain Admin shortcut.

The bounded native adapter invokes absolute system wbadmin.exe with fixed
arguments, repeats preflight and volume binding, streams native output,
and records exit evidence. It is not reachable from a command until
critical volume validation, exclusive destination custody and exact local
operation authorization are implemented. Exit zero does not prove catalog
contents, durability, cryptographic integrity or restorability. No generic
execution surface. Existing centralized authority contracts remain intact.

References:
- https://learn.microsoft.com/windows-server/administration/windows-commands/wbadmin-start-backup
- https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/manage-group-managed-service-accounts
