# Standalone AD recovery profile v1 — proposed implementation slice

Status: draft; not a release or recovery certification. This proposes an explicit
roadmap exception to pull forward Phase 4 and only its required Phase 3 capture
and recovery components. Existing centralized contracts remain unchanged. This
profile must be approved before protected operations are implemented.

## Scope and sequence

1. Read-only Windows-native identity and topology discovery; initial executable
   observes only local domain identity and OS version. Further topology and
   health observations are separate required work.
2. Native capture capability and configurable local fixed-volume destination;
   preserve the supported native backup layout and bind the exact recovery point.
3. Immutable local recovery set, independent verification and recoverable
   encryption/key handling; test interruption, conflicts and storage failures.
4. Independent Recovery Authority, reviewed exact recovery plan and signed
   recovery Job; isolated native restore and real identity-core health checks.
5. Fresh promotion of remaining DCs and replication validation where applicable.
6. Centralized Repository/Journal/controller integration after local acceptance.

Initial validation: Windows Server 2016 single-DC forest. Intended subsequent
validation: Server 2019, 2022, 2025 and mixed 2022/2025 DCs at compatible functional
levels. Platform support is not claimed before native tests. Single DC is an
explicit topology; absent secondary is not a failed replication peer. No fixed
host, forest, drive, FSMO placement, or candidate designation in code.

## Boundaries

Normal privileged capture retains the System Recovery Worker gMSA requirement.
The initial discovery command is read-only, not a service, worker, backup,
recovery authorization mechanism, or general command runner. Windows-native
APIs are preferred. A bounded Windows-native backup interface must be chosen
and documented before capture. Native backup catalog recognition alone is not
cryptographic verification or proof of restoration.

Local destinations must be configured and validated, not boot/system or included
source volumes. Preserve the entire native backup layout, reject conflicts, and
prove independent custody before destructive testing. No backup mutation or
retention/deletion until its ownership and native version semantics are defined.
Do not put recovery keys only on the DC or inside the failed forest. No DSRM
passwords or account secrets in manifests or logs.

Local facts do not imply centralized Repository durability, Journal attestation,
or controller authorization. Missing central facts are explicitly not performed.
The existing signed Job, Recovery Authority, isolation, and health-gate rules
are not waived. An initial native manual backup is a lab safety fallback, not a
Guidon recovery set. No automatic destructive action in the initial slice.

## Acceptance

Discovery must report native local machine role, domain and forest DNS names,
valid domain GUID, OS build, and observation time. Unknown or malformed
native results fail closed. It must not infer writability, topology, FSMO roles,
functional levels, DNS or SYSVOL health, or recoverability from local role data.
Later discovery must establish those separately. Local verification, isolated
restore, identity-core checks and mixed-version replication tests remain required.
