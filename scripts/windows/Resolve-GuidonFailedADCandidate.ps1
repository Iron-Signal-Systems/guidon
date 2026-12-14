# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use governed by the repository LICENSE.
# Administrative reconciliation only: no snapshot deletion, capture,
# registry reset, writer completion or recovery eligibility.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$OperationID,
    [Parameter(Mandatory=$true)][string]$WorkerSID,
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Z]:$')][string]$Drive
)
$ErrorActionPreference='Stop'
if (-not [Environment]::Is64BitProcess) { throw '64-bit PowerShell required' }
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated administrator required' }
if ($OperationID -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$') { throw 'Canonical operation UUIDv7 required' }
$sid=[Security.Principal.SecurityIdentifier]::new($WorkerSID)
if ($sid.Value -cne $WorkerSID) { throw 'Canonical SID required' }
Import-Module ActiveDirectory
$account=Get-ADServiceAccount -Identity $WorkerSID
if ($account.SID.Value -cne $WorkerSID -or $account.ObjectClass -ne 'msDS-GroupManagedServiceAccount') { throw 'Exact gMSA required' }
$svc=Get-CimInstance Win32_Service -Filter "Name='GuidonADCaptureCandidate'"
if ($null -eq $svc -or $svc.State -ne 'Stopped' -or $svc.StartMode -ne 'Manual') { throw 'Dedicated candidate service must be stopped and manual' }

function Get-Digest([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { 'sha256:'+([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function Read-Record([Microsoft.Win32.RegistryKey]$Parent,[string]$Path) {
    $key=$Parent.OpenSubKey($Path,$false)
    if ($null -eq $key) { throw "Missing history record: $Path" }
    try {
        if ($key.SubKeyCount -ne 0 -or $key.ValueCount -ne 1 -or $key.GetValueKind('Record') -ne [Microsoft.Win32.RegistryValueKind]::Binary) { throw 'Unexpected history record shape' }
        $raw=[byte[]]$key.GetValue('Record')
        if ($raw.Length -eq 0 -or $raw.Length -gt 1048576) { throw 'Invalid history record size' }
        return ,$raw
    } finally { $key.Dispose() }
}
function New-ReadOnlyHistoryKey([Microsoft.Win32.RegistryKey]$Parent,[string]$Name) {
    $existing=$Parent.OpenSubKey($Name)
    if ($null -ne $existing) { $existing.Dispose(); throw "Existing key: $Name" }
    $security=New-Object Security.AccessControl.RegistrySecurity
    $security.SetSecurityDescriptorSddlForm($sddl,[Security.AccessControl.AccessControlSections]'Owner,Access')
    $key=$Parent.CreateSubKey($Name,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,$security)
    if ($null -eq $key) { throw 'Unable to create protected history key' }
    return $key
}
function Assert-HistoryACL([Microsoft.Win32.RegistryKey]$Key) {
    $security=$Key.GetAccessControl([Security.AccessControl.AccessControlSections]'Owner,Access')
    if (-not $security.AreAccessRulesProtected -or $security.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544') { throw 'Resolution owner or inheritance mismatch' }
    $rules=@($security.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    $want=@{'S-1-5-18'=[int][Security.AccessControl.RegistryRights]::FullControl;'S-1-5-32-544'=[int][Security.AccessControl.RegistryRights]::FullControl;$WorkerSID=[int][Security.AccessControl.RegistryRights]::ReadKey}
    if ($rules.Count -ne 3) { throw 'Resolution ACL rule count mismatch' }
    foreach ($rule in $rules) {
        $id=$rule.IdentityReference.Value
        if (-not $want.ContainsKey($id) -or $rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $rule.InheritanceFlags -ne 'None' -or $rule.PropagationFlags -ne 'None' -or [int]$rule.RegistryRights -ne $want[$id]) { throw 'Unexpected resolution ACE' }
        $want.Remove($id)
    }
    if ($want.Count -ne 0) { throw 'Incomplete resolution ACL' }
}
$sddl="O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;$WorkerSID)"
$base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
$state=$null
$parent=$null
try {
    $state=$base.OpenSubKey('SOFTWARE\Iron Signal Systems\Guidon\LocalADCapture\State',$true)
    if ($null -eq $state) { throw 'AD capture state missing' }
    $claimBytes=Read-Record $state "Operations\$OperationID"
    $claim=[Text.Encoding]::UTF8.GetString($claimBytes)|ConvertFrom-Json
    if ($claim.schema -cnotin @('guidon.ad_capture_replay_record.v1','guidon.ad_capture_replay_record.v2') -or $claim.operation_id -cne $OperationID -or $claim.worker_sid -cne $WorkerSID) { throw 'Unexpected claim identity' }
    $claimHash=Get-Digest $claimBytes
    $diskKey=[string]$claim.destination_disk_id
    if ($claim.schema -ceq 'guidon.ad_capture_replay_record.v2') { $diskKey+='-'+$OperationID }
    foreach ($path in @("Jobs\$($claim.job_id)","Approvals\$($claim.approval_id)","Nonces\$(([string]$claim.nonce_sha256).Substring(7))","Destinations\$diskKey")) {
        if ((Get-Digest (Read-Record $state $path)) -cne $claimHash) { throw 'Historical claim mismatch' }
    }
    $journalBytes=Read-Record $state "SnapshotJournals\$OperationID"
    $journal=[Text.Encoding]::UTF8.GetString($journalBytes)|ConvertFrom-Json
    if ($journal.schema -cne 'guidon.ad_snapshot_journal.v1' -or $journal.operation_id -cne $OperationID -or $journal.claim_sha256 -cne $claimHash -or $journal.state -cne 'snapshot_ids_defined_prepare_not_observed' -or @($journal.members).Count -eq 0) { throw 'Historical snapshot journal mismatch' }
    $journalHash=Get-Digest $journalBytes
    $volume=Get-Volume -DriveLetter $Drive.Substring(0,1)
    $disk=Get-Partition -DriveLetter $Drive.Substring(0,1)|Get-Disk
    if ($volume.UniqueId -ine $claim.destination_volume_guid -or ([string]$disk.Guid).Trim('{}') -ine $claim.destination_disk_id -or $volume.FileSystem -ne 'NTFS' -or $volume.HealthStatus -ne 'Healthy' -or $disk.IsOffline -or $disk.IsReadOnly) { throw 'Historical destination identity mismatch' }
    $package=Join-Path ($Drive+'\') "Guidon-AD-$OperationID"
    $directory=Get-Item -LiteralPath $package -Force
    if (-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Ordinary failed package directory required' }
    $members=@(Get-ChildItem -LiteralPath $package -Force)
    if ($members.Count -ne 2 -or @($members|Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -cnotin @('data.gad','manifest.gad')}).Count -ne 0) { throw 'Only an unpublished two-member candidate can be reconciled by this tool' }
    $ids=@($journal.members|ForEach-Object {([string]$_.snapshot_id).Trim('{}')})
    $set=([string]$journal.snapshot_set_id).Trim('{}')
    function Assert-NoHistoricalSnapshot {
        $shadows=@(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop)
        if (@($shadows|Where-Object {([string]$_.SetID).Trim('{}') -ieq $set -or ([string]$_.ID).Trim('{}') -iin $ids}).Count -ne 0) { throw 'Historical snapshot still enumerated; leave operation held' }
    }
    Assert-NoHistoricalSnapshot
    Write-Host "OPERATION_ID=$OperationID"
    Write-Host "CLAIM_SHA256=$claimHash"
    Write-Host "JOURNAL_SHA256=$journalHash"
    $members|Select-Object Name,Length,LastWriteTimeUtc|Format-Table -AutoSize
    $members|ForEach-Object {Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256}|Format-Table -AutoSize
    Write-Host 'EXACT_JOURNALED_SNAPSHOT_NOT_ENUMERATED'
    Write-Host 'Review the failed capture evidence. This decision does not certify writer completion, backup success or recoverability.'
    if ((Read-Host "Type the operation UUID to reconcile this failed unpublished candidate") -cne $OperationID) { throw 'Administrative reconciliation cancelled' }
    if ((Get-Service GuidonADCaptureCandidate).Status -ne 'Stopped') { throw 'Candidate service changed' }
    Assert-NoHistoricalSnapshot
    if ((Get-Digest (Read-Record $state "Operations\$OperationID")) -cne $claimHash -or (Get-Digest (Read-Record $state "SnapshotJournals\$OperationID")) -cne $journalHash) { throw 'History changed during review' }

    $parent=$state.OpenSubKey('Resolutions',$true)
    if ($null -eq $parent) { $parent=New-ReadOnlyHistoryKey $state 'Resolutions' }
    Assert-HistoryACL $parent
    $record=[ordered]@{
        schema='guidon.ad_capture_history_resolution.v1'
        operation_id=$OperationID
        claim_sha256=$claimHash
        journal_sha256=$journalHash
        reviewed_utc=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ',[Globalization.CultureInfo]::InvariantCulture)
        state='failed_unpublished_candidate_preserved_snapshot_absence_reviewed'
    }
    $bytes=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress))
    $child=New-ReadOnlyHistoryKey $parent $OperationID
    try {
        Assert-HistoryACL $child
        $child.SetValue('Record',$bytes,[Microsoft.Win32.RegistryValueKind]::Binary)
        $child.Flush()
        if ((Get-Digest ([byte[]]$child.GetValue('Record'))) -cne (Get-Digest $bytes)) { throw 'Terminal record readback mismatch' }
    } finally { $child.Dispose() }
    $parent.Flush()
    $state.Flush()
    Write-Host 'GUIDON_AD_FAILED_HISTORY_RESOLUTION_WRITTEN_NATIVE_VALIDATION_REQUIRED'
    Write-Host 'EXISTING_CLAIMS_JOURNAL_AND_PACKAGE_PRESERVED'
} finally {
    if ($parent) { $parent.Dispose() }
    if ($state) { $state.Dispose() }
    $base.Dispose()
}
