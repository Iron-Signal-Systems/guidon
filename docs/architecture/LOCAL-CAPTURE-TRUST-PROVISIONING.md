# Local capture trust and state provisioning

Draft, not activation. The Windows administrator provisions a fresh 64-bit
HKLM LocalCapture subtree using the supplied Server Core compatible setup
script while the worker is stopped. It accepts a raw 32-byte public key and
an independently obtained SHA-256 key pin. No private key is installed on
the DC. The script refuses an existing root; partial provisioning requires
explicit administrative review, never automatic deletion/reset. It assumes
no concurrent privileged provisioning or changes and trusted HKLM ancestors.

Trust owner is Builtin Administrators; SYSTEM and Administrators have full
access, the exact gMSA has read access. State parent keys are protected,
owned by Administrators, grant the gMSA query/enumerate/create-subkey and
read-control permissions, and give descendants limited inherited write
permissions for records. An inherited OWNER RIGHTS read-control ACE limits
implicit owner DACL modification. No worker DELETE or WRITE_DAC permission
is deliberately granted. The worker can still change values in its own
descendant keys; this is not tamper evidence against a compromised worker.
Backup Operators and privileged principals are outside the threat boundary.

Native GetSecurityInfo plus Windows SDDL conversion compares actual owner
and DACL with the exact expected profile. The native-converted owner and
protected-DACL prefix must match exactly; only simple explicit allow ACEs
with profile-supported flags are accepted, comparing an order-independent
multiset of complete normalized ACEs. Unexpected entries fail closed.
The worker reads exact binary public key and pin values and checks the
hash. The read-only InspectProvisionedCaptureTrust helper requires a valid
service gMSA token and checks both state parent ACLs and trust key. The
reservation implementation is not yet wired to this helper. No service
verb exposes it yet. Provisioning and descriptor inheritance must be tested
on DC16, including denial of trust modification by the gMSA and persistence
after restart. Do not call a provisioned state accepted before that test.

A pin in protected registry configuration is local administrator trust,
not independent recovery authorization, attestation, or protection against
privileged rollback. Ancestor ACLs, external WSB ownership, protected policy
artifact transport, integration, startup reconciliation and crash tests
remain required before capture. Do not provision the lab until a reviewed
public key and independent pin exist.

DC16 native policy acceptance passed trust, signature, scope and live
plan matching, but initially refused the Operations state parent because
Windows reordered the five allow ACEs (both state parents were inspected
and matched the intended owner, protection, trustee masks and flags).
The verifier now ignores only order of the native-normalized allow ACEs;
no ACL or staged policy rewrite is required. Tests cover the observed
ordering and refusal of additional, missing or altered ACEs, changed
ownership/protection, deny and inherited ACEs. Native rerun is required.
