# Proposed local capture policy v1

Draft, not approved for execution. This is a separate proposed purpose
GUIDON:LOCAL-CAPTURE-POLICY:V1; no existing Signature v1 purpose is changed.
Use the exact-byte and detached Ed25519 envelope conventions in Signature v1.
Use a dedicated local capture authority key, separate from Recovery Authority
and centralized authorities. This draft does not permit restores or deletion.

The flat JSON policy binds schema/version, UUIDv7 operation ID, host, domain
GUID, exact worker SID, destination drive and volume GUID, minimum available
bytes, issued and expiry timestamps, and the fixed operation
windows_bmr_system_state_copy. Lifetime is at most 24 hours. Both artifacts
are bounded to 8192 bytes and reject unknown/duplicate fields, nested values,
non-ASCII scalars and malformed encodings. Signature verification checks the
exact original bytes, purpose, key identity and time.

The verifier is not exposed by the worker service and does not confer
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
