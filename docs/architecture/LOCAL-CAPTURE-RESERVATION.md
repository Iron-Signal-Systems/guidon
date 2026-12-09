# Local capture reservation and operation state

Proposed local profile, no activation. A protected, pre-provisioned native
64-bit HKLM registry subtree holds Operations and Destinations. The worker
must never create its trust boundary, grant itself access, remove claims,
or retry an interrupted operation. Provisioning and ACL verification are
separate remaining work. The initial implementation does not certify
registry ACLs or expose this capability to the CLI/service.

Use RegCreateKeyExW with nonvolatile keys and require the created-new
disposition. An existing key, even an empty partial key, is a hold.
Record the operation UUID, exact policy and plan digests, destination volume
GUID and GPT disk identity, and creation time, without the signed body.
Consume operation identity before attempting destination ownership. Reserve
by GPT disk GUID rather than drive letter or disk number. RegSetValueExW
writes a binary record; RegFlushKey must succeed before the next transition.
Registry flush is synchronous and intentionally occurs only at operation
boundaries, not per backup file. Native crash/power-loss testing remains
required before claiming durable replay exclusion.

State transitions (each is an exclusive new subkey):
destination_reserved -> native_start_intent -> native_process_started ->
native_exit_zero_catalog_unverified OR native_exit_failed_or_interrupted.
native_start_intent may also transition to native_start_failed. Start intent
must be flushed before process launch. PID and exit evidence are required
for observed exit. Missing, partial, unknown or nonterminal state stays
held. Even exit zero stays held pending catalog and independent verification.
The classification helper is implemented; startup registry enumeration and
reconciliation are not yet implemented. No auto-release, deletion, overwrite,
or automatic retry exists. A new operation cannot reserve an existing disk
claim. Administrative release requires a future explicit custody contract.

This is host-local Guidon serialization, not exclusive OS volume locking
and not protection against other WSB callers, privileged storage changes,
registry rollback, host reinstall or disk migration. Do not activate capture
until external backup scheduling/ownership, protected state provisioning,
scope revalidation, and native tests are resolved. No drive, host or forest
is hardcoded; the fixed registry namespace is product configuration.
