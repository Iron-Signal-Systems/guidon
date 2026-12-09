# One-use local capture lab issuance

The administrator-side guidon-local-policy command issues exactly one typed
draft local capture policy for an explicitly reviewed plan digest, host,
domain, worker SID, destination, capacity and validity interval. It is not
a generic signing interface. It generates UUIDv7 operation and signature
IDs and a fresh Ed25519 authority, self-verifies the output, and writes
only the exact policy, signature, raw public key and pin in a new output
directory. It refuses an existing directory and retains partial output on
failure. File synchronization is not proof of directory crash durability.

Run off the DC, on an independently controlled administration workstation.
Review the full observed plan, verify its source volumes and destination,
and confirm its exact digest. Obtain the displayed key pin directly from
the issuer and independently compare it when provisioning the DC. Do not
derive trusted pin from an untrusted copied artifact. The utility does not
send any files or modify the DC. It does not establish human presence,
independent recovery authority or approval to execute the unapproved draft.

The private key is not returned or written by the issuer; memory clearing
is best effort, not a guarantee against OS/runtime copies. The one-use
authority is intentionally limited to a single lab policy. Loss, expiry or
a changed plan requires a separately reviewed new provisioning procedure;
do not reset existing operation or destination state to accommodate it.
Production authority custody/rotation and reusable policy staging are
separate requirements. Do not use this utility as a production authority.
