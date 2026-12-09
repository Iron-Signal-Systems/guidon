# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Use of this source code is governed by the Guidon
# Source Review License, Version 1.0, found in the repository root LICENSE file.
# Read-only native acceptance. No service, backup, registry or volume changes.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$WorkerPath,
    [Parameter(Mandatory=$true)][string]$ExpectedComputer,
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Z]:$')][string]$Target,
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Z]:$')][string]$SafetyBackup,
    [Parameter(Mandatory=$true)][ValidateRange(1,16777215)][uint64]$MinimumFreeGiB,
    [Parameter(Mandatory=$true)][string]$ExpectedWorkerSID
)
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ine $ExpectedComputer) { throw 'Wrong computer' }
if ($Target -eq $SafetyBackup) { throw 'Test target and safety backup must be distinct' }
if (-not [IO.Path]::IsPathRooted($WorkerPath) -or -not (Test-Path -LiteralPath $WorkerPath -PathType Leaf)) { throw 'Explicit worker executable required' }
$script:Failures=0
$script:Plans=@()
function Invoke-Check([string]$Name,[scriptblock]$Action) {
    Write-Host "`n===== $Name ====="
    try {
        & $Action
        Write-Host "CHECK_PASS: $Name"
    } catch {
        $script:Failures++
        Write-Host "CHECK_FAIL: $Name : $($_.Exception.Message)"
    }
}
function Invoke-Worker([string[]]$Arguments,[bool]$ExpectSuccess=$true) {
    # Windows PowerShell 5.1 may turn native stderr into nonterminating errors.
    $previous=$ErrorActionPreference
    try {
        $ErrorActionPreference='Continue'
        $lines=@(& $WorkerPath @Arguments 2>&1)
        $code=$LASTEXITCODE
    } finally { $ErrorActionPreference=$previous }
    $text=($lines | ForEach-Object { $_.ToString() }) -join "`n"
    Write-Host $text
    Write-Host "Worker exit: $code"
    if ($ExpectSuccess -and $code -ne 0) { throw "Native worker failed ($code)" }
    if (-not $ExpectSuccess -and $code -ne 1) { throw "Expected worker refusal (exit 1), got $code" }
    return $text
}
function Get-ExactVolumeGuid([string]$Drive) {
    $v=Get-Volume -DriveLetter $Drive.Substring(0,1)
    $id=[string]$v.UniqueId
    if ($id -notmatch '^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$') { throw "Unexpected volume identity for $Drive" }
    return $id
}
Write-Host "===== HOST AND WORKER ====="
hostname
[DateTime]::UtcNow.ToString('o')
Get-FileHash -LiteralPath $WorkerPath -Algorithm SHA256 | Format-List
Get-Volume | Select-Object DriveLetter,FileSystemLabel,FileSystem,UniqueId,Size,SizeRemaining | Format-Table -AutoSize

Invoke-Check 'Native critical-volume provider' {
    Import-Module WindowsServerBackup -ErrorAction Stop
    $vol=@(Get-WBVolume -CriticalVolumes)
    if ($vol.Count -eq 0) { throw 'No critical volume observed' }
    $vol | Select-Object MountPoint,MountPath,VolumeId,VolumeName,VolumeLabel | Format-List
    Write-Host ('WBVolume properties: '+(($vol[0].PSObject.Properties.Name | Sort-Object) -join ', '))
}
Invoke-Check 'Native safety backup catalog provider' {
    $targetObject=New-WBBackupTarget -VolumePath $SafetyBackup
    $sets=@(Get-WBBackupSet -BackupTarget $targetObject -MachineName $env:COMPUTERNAME)
    if ($sets.Count -eq 0) { throw 'No safety backup set observed' }
    foreach ($s in $sets) {
        Write-Host ('WBBackupSet properties: '+(($s.PSObject.Properties.Name | Sort-Object) -join ', '))
        $s | Select-Object VersionId,BackupSetId,SnapshotId,BackupTime,RecoverableItems,VssBackupOption | Format-List
        @($s.Volume) | Select-Object MountPoint,MountPath,VolumeId,VolumeName | Format-List
    }
}
Invoke-Check 'Native ownership provider diagnostics' {
    $policy=@(Get-WBPolicy | Where-Object { $null -ne $_ })
    Write-Host "Policy count: $($policy.Count)"
    $job=@(Get-WBJob | Where-Object { $null -ne $_ })
    Write-Host "Job count: $($job.Count)"
    $job | Select-Object JobState,StartTime,EndTime,JobType | Format-List
}
Invoke-Check 'Guidon ownership observation' {
    $raw=Invoke-Worker -Arguments @('backup-ownership')
    $o=$raw | ConvertFrom-Json
    if ($o.state -cne 'no_active_job_or_policy_observed') { throw "Ownership not clear: $($o.state)" }
}
Invoke-Check 'Guidon safety catalog observation' {
    $guid=Get-ExactVolumeGuid $SafetyBackup
    $raw=Invoke-Worker -Arguments @('catalog','-target',$SafetyBackup,'-volume-guid',$guid)
    $o=$raw | ConvertFrom-Json
    if (@($o.sets).Count -eq 0 -or $o.destination_volume_guid -ine $guid) { throw 'Missing catalog or changed destination' }
}
foreach ($iteration in 1,2) {
    Invoke-Check "Guidon full capture plan $iteration" {
        $raw=Invoke-Worker -Arguments @('plan','-target',$Target,'-minimum-free-gib',[string]$MinimumFreeGiB)
        $p=$raw | ConvertFrom-Json
        if ($p.plan_sha256 -cnotmatch '^sha256:[0-9a-f]{64}$' -or $p.capture_state -cne 'not_performed' -or
            $p.preflight.destination.volume_guid -ine (Get-ExactVolumeGuid $Target) -or
            @($p.required_volumes).Count -eq 0 -or $p.provider_state -cne 'wsb_critical_volumes_observed') {
            throw 'Incomplete capture plan'
        }
        $script:Plans+=,$p
    }
}
Invoke-Check 'Stable capture scope' {
    if ($script:Plans.Count -ne 2 -or $script:Plans[0].plan_sha256 -cne $script:Plans[1].plan_sha256) { throw 'Repeated plan digests differ or unavailable' }
}
Invoke-Check 'Existing safety backup refusal' {
    $null=Invoke-Worker -Arguments @('preflight','-target',$SafetyBackup,'-minimum-free-gib',[string]$MinimumFreeGiB) -ExpectSuccess $false
}
Invoke-Check 'Insufficient destination capacity refusal' {
    $null=Invoke-Worker -Arguments @('preflight','-target',$Target,'-minimum-free-gib','17179869183') -ExpectSuccess $false
}
Invoke-Check 'Interactive worker identity refusal' {
    $null=Invoke-Worker -Arguments @('identity','-expected-sid',$ExpectedWorkerSID) -ExpectSuccess $false
}
Write-Host "`n===== READ-ONLY ACCEPTANCE SUMMARY ====="
Write-Host "Failed checks: $script:Failures"
if ($script:Failures -ne 0) { exit 1 }
Write-Host 'ADMINISTRATIVE_READ_ONLY_CHECKS_PASS'
Write-Host 'gMSA plan/service, protected trust, policy and crash acceptance remain separate.'
