# Local AD recovery metadata — discovery slice

The read-only metadata command extends native topology discovery using local
authenticated LDAP, NetShareGetInfo and the read-only NTDS registry key.
It observes sites (including empty sites), subnet assignment, conventional
directory DNS partitions, GPO display names/DNs, managed-account names/DNs
and categories, object counts, DFSR SYSVOL subscription configuration, share
paths and NTDS database/log/working directory registry values.

Initial profile: single-domain forest at the forest root. Conventional DNS
naming contexts are selected from directory cross-references. DNS zone
objects do not establish runtime DNS service configuration, loaded zones,
records, delegation, custom partition completeness or DNS health. The
command does not query password, key or credential attributes. Registry
strings are preserved with their original type; no volume coverage is inferred.

Directory searches retain the existing 1000-entry bounded-result contract.
Size-limit, referral, timeout and missing required values fail explicitly.
These are counts of visible results matching the documented filters, not
a guaranteed complete count on larger or access-restricted directories.
Paged enumeration must be added before claiming support for larger forests.
The observations span multiple reads and are not an atomic recovery snapshot.

DFSR subscription enabled is configuration, not DFSR runtime health.
Share presence is not successful authentication or SYSVOL content validation.
Health and critical-volume coverage remain not performed/not observed.
A future native capture worker must establish the actual required volumes and
bind metadata to the exact backup version. This command is not a recovery set.

Acceptance: on the first lab DC, compare directory identity, sites/subnets,
object counts, standard directory DNS partitions, share paths and NTDS paths
against native administrative tools. Keep names and DNs in protected local
storage, not public issue reports. Test member-server refusal and mixed
version DCs separately. No changes to the existing backup or directory.
