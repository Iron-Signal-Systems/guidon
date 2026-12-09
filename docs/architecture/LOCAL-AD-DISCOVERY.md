# Local AD directory discovery — initial implementation

The read-only topology command uses Windows Wldap32 with the current logon,
LDAP v3, SASL encryption, no referral chasing, and no automatic reconnect.
It binds to the local DC hostname and compares RootDSE dnsHostName to that
hostname. It does not accept arbitrary LDAP queries or credentials.

The local domain SID is decoded from binary objectSid. Functional levels and
local GC readiness/synchronization are RootDSE observations. All five FSMO
owners are DSA distinguished names. The configuration partition provides
forest DSA inventory, server DNS names, site DNs, GC configuration and RODC
observations. A successful bounded search is required; errors, missing
required attributes, unmatched FSMO owners, and size-limit results fail closed.

This is a view from one DC, not a transactionally consistent forest snapshot
or live validation of all peers. Multi-domain forest recovery is not supported
by this discovery slice. A DSA object can be stale. Configured GC is distinct
from GC readiness. No recovery readiness, candidate eligibility, DNS/SYSVOL
health, subnet inventory or replication health is established yet.
No data is written to AD or the existing backup. The standalone recovery
profile remains a draft.

Native API references:
- https://learn.microsoft.com/windows/win32/api/winldap/nf-winldap-ldap_set_optionw
- https://learn.microsoft.com/windows/win32/api/winldap/nf-winldap-ldap_bind_sw
- https://learn.microsoft.com/windows/win32/api/winldap/nf-winldap-ldap_get_values_lenw
- https://learn.microsoft.com/windows/win32/adschema/rootdse
- https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/bf8afb5f-1ae0-45de-8445-8a717ea5124a

Native acceptance: compare against the existing administrative AD baseline,
including exact domain SID, all five owner DNs, and the DC inventory.
AdminBox must refuse both discover and topology because it is not a DC.
