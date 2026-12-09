# Local AD capture source-volume mapping

No fixed drive or directory is assumed. The preflight keeps an individual
component record for the Windows installation, DFSR SYSVOL subscription,
SYSVOL/NETLOGON share definitions and the three observed NTDS registry paths.
REG_EXPAND_SZ is expanded through Windows in the executing worker environment;
unresolved variables fail. Each path is opened for metadata, following
junctions/mount points, and GetFinalPathNameByHandleW obtains a normalized
local volume GUID path. Remote, unavailable and malformed source paths fail.
Deduplicate the physical source volumes by normalized volume GUID, not by
drive letter. Keep per-component evidence and distinct underlying disk IDs.

The dormant capture adapter builds a typed -include list of those complete
volumes in addition to -allCritical, -systemState and -vssCopy. A separate
native backup-provider critical set is still required before authorization.
The catalog must eventually prove coverage of both sets for the exact
version. No source path, drive, or volume identity is hardcoded.

This resolves the configured paths themselves, not every nested reparse
point inside a directory tree; a nested mount inventory is still required
for supported profiles that place additional workload content there.
Single-extent NTFS data volumes remain the initial supported source profile.
Provider-required EFI/system and additional writer volumes are not assumed
from these observations. No claim of backup success or complete coverage.
The capture adapter remains disabled.

References:
- https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew
- https://learn.microsoft.com/windows-server/administration/windows-commands/wbadmin-start-backup

Acceptance: verify same-volume deduplication on DC16, then test separated
NTDS/SYSVOL volumes and directory mount points on a disposable DC. Require
refusal of a destination sharing any source disk. Never move the existing
DC database or SYSVOL solely to exercise a test. Server Core support is
required.
