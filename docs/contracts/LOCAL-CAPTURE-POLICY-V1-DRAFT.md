# Proposed local capture policy v1

Draft, not approved for execution. This is a separate proposed purpose
GUIDON:LOCAL-CAPTURE-POLICY:V1; no existing Signature v1 purpose is changed.
Use the exact-byte and detached Ed25519 envelope conventions in Signature v1.
Use a dedicated local capture authority key, separate from Recovery Authority
and centralized authorities. This draft does not permit restores or deletion.

The flat JSON policy binds schema/version, UUIDv7 operation ID, host, domain
GUID, exact worker SID, destination drive and volume GUID, minimum available
bytes, reviewed capture plan SHA-256, issued and expiry timestamps, and the fixed operation
windows_bmr_system_state_copy. Lifetime is at most 24 hours. Both artifacts
are bounded to 8192 bytes and reject unknown/duplicate fields, nested values,
non-ASCII scalars and malformed encodings. Signature verification checks the
exact original bytes, purpose, key identity and time.

The verifier is exposed only by the read-only plan service probe and does not confer
authorization. Required before activation: approve this draft and the local
profile; establish protected trust-anchor provisioning and ACLs; bind the
verified policy to the local service token and destination observations;
establish critical-volume coverage including boot/system volumes; exclude
concurrent backup ownership and drive remapping; establish crash-durable
single-use operation state. No caller-supplied key is trusted by default.

The operation claim helper uses exclusive file creation, write, sync and
close; it never overwrites or removes an incomplete claim. It requires a
trusted protected directory and is not itself proof of crash-durable
publication or replay exclusion across reinstalls. No execution uses it yet.
The permanent worker must record interrupted and indeterminate outcomes
and never automatically retry an unknown native backup operation.

All current lab targets except the administration workstation are Server Core.
Runtime operation, installer and recovery controls must be CLI/service
capable without interactive desktop dependencies.

The draft plan_sha256 is required and commits to a deterministic local scope
projection: domain GUID, destination volume/disk identity and partition layout,
source disk identities/layouts, configured and resolved component paths, and
the required volume set including inclusion reasons and disk mappings. Exclude
timestamps and free-space counters. Sort lists by stable observed identifiers;
disk renumbering or a changed component path requires fresh review. The
projection is a Guidon producer serialization, not JSON canonicalization of
the signed policy. This is an incompatible change to the unapproved draft;
no previous draft policy is accepted.

A candidate verification key must match a separately provisioned trusted
SHA-256 pin before signature checking. The pin must originate from protected
administrator-controlled deployment configuration, never from the policy or
its signature envelope. The helper checks the pin; trusted native
provisioning, ACLs and worker activation are still pending. No execution
entry point is introduced and no new authorization is established.

The initial draft accepts one administrator-staged policy pair under the
protected LocalCapture Policy registry key. Store exact bounded binary
Payload and Signature values. No secret or private key belongs in these
artifacts; this is a local capture policy, not a centralized Job body.
Stage only on a stopped worker with no concurrent administrator, refuse
overwrite, and require exact native ACL verification. Policy replacement
and retention semantics are not implemented. The verify-policy probe
checks the pinned key, exact signature, actual gMSA, discovered host FQDN,
domain, complete observed plan digest, configured destination and capacity,
local claim state, and expiry again after observation. Successful output
is draft_not_approved_for_execution. No reservation or launch is performed.
The staging script requires native acceptance, including partial provisioning
and actual worker permissions. Registry enumeration is not an atomic
authorization transaction. The execution path must still acquire a claim
and revalidate before launch; external WSB ownership remains unestablished.
