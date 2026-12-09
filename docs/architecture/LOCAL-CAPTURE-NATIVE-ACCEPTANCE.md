# Consolidated native local capture acceptance

Do not enable protected capture from CI success alone. First build the
current development branch on AdminBox and transfer the worker binary
and Test-GuidonLocalCaptureReadiness.ps1 over the existing administrative
SMB channel. Verify SHA-256 on the DC. Run the script elevated on the
expected Server Core DC, specifying the fresh test target and existing
safety backup separately. It performs only read-only discovery and refusal
tests; neither backup disk is modified. It collects WSB property names
and bounded projections, not passwords or arbitrary directory objects.
The provider diagnostic sections intentionally run independently of the
Guidon checks so a failure does not hide the evidence needed to fix it.

Verify the existing safety backup's version and snapshot identifiers
against prior native wbadmin output. Compare the complete observed plan
against actual AD and critical volume layout. Two matching digests are
necessary, not sufficient, to establish the reviewed scope. A negative
test exit code proves refusal, not the exact intended reason: review
the error text. The script does not claim gMSA acceptance.

Second, stage the current worker in the protected Program Files probe
directory, verify ACL and hash, register the plan-only probe under the
existing gMSA and correlate fresh SCM start/PID with Application event
JSON. Compare the gMSA plan digest with the elevated plan. Only after
both pass, issue the reviewed lab policy off-DC and provision/stage
trust and policy. Verify the protected service mode and negative cases
before any backup activation. Existing probe registration must not be
overwritten; use an explicit reviewed service change procedure.
No private key is transferred. Capture remains dormant until draft
approval, external WSB coordination and native acceptance.

Do not delete, format, modify or use the manual safety backup as the
capture target. Do not restore the DC in place. Independent custody and
isolated restore are separate later gates.
