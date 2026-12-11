# Local recovery artifact integrity baseline

Separate Windows administrator-side read-only utility, not a capture or
restore worker. Run after the capture service has stopped and coordinate
exclusive administrative access to the local backup destination. Supply
the reviewed operation UUID, destination volume GUID and disk GUID, exact
native backup set and snapshot IDs. The operation ID is an operator-supplied
association, not independently authenticated by this utility. Before and
after scanning, require destination identity, no observed active native job
or policy, and a matching single-set native catalog.

Traverse the entire WindowsImageBackup directory, including hidden ordinary
files and empty directories; refuse reparse points and bounded-inventory
violations. Open each file for read only, without write/delete sharing,
hash its unnamed data stream using SHA-256 once, and compare file identity,
size, attributes and timestamps before/after reading. Repeat the metadata
inventory before publishing. The manifest is emitted to standard output
only on success; retain outside the backup disk and independently compare
its digest. Do not redirect output into WindowsImageBackup.

This is an observed file-content baseline, not a signed integrity proof,
a volume image, independent custody or proof of restore. It does not cover
alternate streams, ACLs, volume-level VSS metadata, unused sectors or
physical storage integrity. No atomic snapshot or protection against a
concurrent privileged writer is established. Native tree layout and
permissions must be tested, and a block-level independent copy and isolated
restoration are still required. No policy reissuance or capture restart.
