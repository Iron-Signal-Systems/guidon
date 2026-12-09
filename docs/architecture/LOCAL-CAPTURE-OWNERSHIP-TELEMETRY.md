# Native backup ownership observation and telemetry

Read-only backup-ownership command uses the fixed WSB provider queries
Get-WBPolicy and Get-WBJob. A configured policy is a hold; an active or
unrecognized job state is a hold. Only explicitly absent job or recognized
terminal job with observed end timestamp can permit the point-in-time idle
observation. Query errors, including a provider that reports absent policy
as an error, fail closed until native behavior is established. No schedule
is changed and no external job is stopped. Native property names and
terminal values must be verified on DC16. The dormant execution integration
checks ownership before reservation and again after scope revalidation.
These observations do not exclude an external caller racing the launch;
administrative backup ownership coordination remains mandatory.

Native backup output is drained and counted without logging arbitrary
paths or raw output. The adapter emits structured JSON with operation ID,
process ID, lifecycle observation, elapsed time and cumulative native output
bytes at launch, every 30 seconds while waiting, and exit. This is liveness
telemetry, not bytes backed up, percentage complete or successful catalog
verification. Telemetry does not add WSB polling, per-file persistence or
unbounded buffers. The supplied sink must be bounded/nonblocking in the
future service integration; a slow/blocking sink is not yet isolated.
Logging errors do not break child output pipes. A final logging failure
retains capture custody and prevents further acceptance in this invocation.
No public capture activation exists.

Microsoft provider references:
https://learn.microsoft.com/powershell/module/windowsserverbackup/get-wbjob
https://learn.microsoft.com/powershell/module/windowsserverbackup/get-wbpolicy

Native DC16 Server 2016 Core acceptance on 2026-12-09 returned zero
configured policies and one empty WBJob object: JobState Unknown, JobType
None, null StartTime and EndTime. Recognize only that exact empty tuple
(including native null/minimum/filetime-zero timestamp representations),
preserve the placeholder indicator, and keep other unknown states held.
Missing native properties or unexpected timestamp types refuse. Terminal
jobs must have a known nonempty type and ordered start/end times.
This correction requires native revalidation; it does not provide an
exclusive backup lock. Catalog and repeated plan checks passed on DC16:
both unlettered system-reserved and Windows/AD volumes were observed in
the manual safety catalog and required plan. No capture was performed.

The first corrected DC16 query exited 1 without exposing provider stderr.
Accept explicit empty-string job timestamps in addition to native null
and minimum time representations. This is a compatibility hypothesis,
not yet a verified diagnosis. Missing properties, nonempty strings and
unexpected types still fail closed. Preserve bounded provider diagnostics
(maximum 4096 input bytes plus truncation marker) for native investigation.
