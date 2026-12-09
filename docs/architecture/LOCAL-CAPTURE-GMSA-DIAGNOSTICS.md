# gMSA plan permission diagnostics

DC16 native administrator plan and ownership checks passed. The actual
gMSA plan service started and passed its identity gate, then returned
Access is denied during plan construction. The exact native call is not
yet established. Preserve API/stage context and emit a bounded secondary
diagnostic record on ordinary plan failure. Probe destination GUID,
root listing, volume metadata, raw extent, disk layout, AD topology,
recovery metadata, Windows path and WSB provider independently. No added
privilege, ACL modification, impersonation or backup operation.
A diagnostic pass does not override the original plan failure. Query
Application log by time and filter ProviderName afterward; the unregistered
classic source is not reliably usable in a Get-WinEvent provider filter.
