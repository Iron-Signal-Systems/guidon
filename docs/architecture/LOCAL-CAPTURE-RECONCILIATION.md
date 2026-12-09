# Local capture state reconciliation

The read-only gMSA plan service optionally accepts -verify-state. It checks
the independently provisioned trust and state parent ACLs, reads bounded
registry operation and destination claims, and compares exact reservation
records across both indexes. The output includes the key pin, inventory
counts, target disk GUID, last observed stage and conservative hold status.
No policy body, private key or arbitrary command is exposed.

The reader validates the exact local producer record encoding and legal
stage prefixes, including operation binding, ordering and PID consistency.
Empty, partial, mismatched or unknown records are not deleted. Conflicting
state prevents reporting an unused target. At most 4096 claims per index
are enumerated; exceeding the limit is a refusal, not truncation. No
automatic retry, release or repair. An observed empty target index is not
exclusive destination ownership. Run while no capture or administrative
mutation is in progress; enumeration is not an atomic snapshot. Native
ACL inheritance, crash behavior and external backup ownership remain
acceptance gates.

The optional service probe preserves the original unprovisioned plan-only
test. Both modes remain read-only and cannot initiate backup.
