// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf8"
	"time"
)

// Query only provider state; never stop a job or modify a schedule.
const ownershipQuery=`$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
Import-Module -Name (Join-Path $PSHOME 'Modules\WindowsServerBackup\WindowsServerBackup.psd1') -ErrorAction Stop
$p=@(WindowsServerBackup\Get-WBPolicy | Where-Object { $null -ne $_ })
$j=@(WindowsServerBackup\Get-WBJob | Where-Object { $null -ne $_ })
if ($p.Count -gt 1 -or $j.Count -gt 1) { throw 'Ambiguous WSB provider state' }
$policy='no'; if ($p.Count -eq 1) { $policy='yes' }
$job='no'; $state='none'; $type='none'; $start='none'; $end='none'
if ($j.Count -eq 1) {
    $job='yes'
    if ($null -eq $j[0].PSObject.Properties['JobState']) { throw 'Missing JobState' }
    $state=[string]$j[0].JobState
    if ([string]::IsNullOrWhiteSpace($state)) { throw 'Empty JobState' }
    foreach ($name in @('JobType','StartTime','EndTime')) {
        if ($null -eq $j[0].PSObject.Properties[$name]) { throw "Missing job property: $name" }
    }
    $type=[string]$j[0].JobType
    if ([string]::IsNullOrWhiteSpace($type)) { throw 'Empty JobType' }
    function Format-JobTime($value) {
        if ($null -eq $value -or ($value -is [string] -and $value.Length -eq 0)) { return 'none' }
        if ($value -isnot [datetime]) { throw ('Invalid native job time type: '+$value.GetType().FullName) }
        if ($value -eq [datetime]::MinValue -or $value -eq [datetime]::FromFileTimeUtc(0)) { return 'none' }
        return $value.ToUniversalTime().ToString('o',[Globalization.CultureInfo]::InvariantCulture)
    }
    $start=Format-JobTime $j[0].StartTime
    $end=Format-JobTime $j[0].EndTime
}
[pscustomobject]@{policy_present=$policy;job_present=$job;job_state=$state;job_type=$type;job_start_utc=$start;job_end_utc=$end} | ConvertTo-Json -Compress
`

// InspectBackupOwnership reports a point-in-time observation, not OS-wide
// exclusion. Provider errors are refusals, never evidence of idle state.
func InspectBackupOwnership() (BackupOwnershipObservation,error) {
	var o BackupOwnershipObservation
	dir,err:=backupSystemDirectory()
	if err!=nil {return o,err}
	ctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute)
	defer cancel()
	cmd:=exec.CommandContext(ctx,filepath.Join(dir,"WindowsPowerShell","v1.0","powershell.exe"),"-NoLogo","-NoProfile","-NonInteractive","-Command",ownershipQuery)
	cmd.Dir=dir
	cmd.WaitDelay=5*time.Second
	var stdout,stderr boundedOutput
	cmd.Stdout=&stdout;cmd.Stderr=&stderr
	if err:=cmd.Run();err!=nil {return o,fmt.Errorf("WSB ownership query: %w: %s",err,ownershipDiagnostic(&stderr))}
	if stdout.overflow || stderr.overflow || stderr.buf.Len()!=0 {return o,fmt.Errorf("incomplete or diagnostic ownership output: %s",ownershipDiagnostic(&stderr))}
	return decodeOwnership(stdout.buf.Bytes(),time.Now().UTC())
}

// Keep provider errors useful without allowing unbounded output in service events.
func ownershipDiagnostic(b *boundedOutput) string {
	raw:=b.buf.Bytes()
	truncated:=b.overflow || len(raw)>4096
	if len(raw)>4096 {raw=raw[:4096]}
	message:=strings.TrimSpace(strings.ToValidUTF8(string(raw),"\uFFFD"))
	if !utf8.ValidString(message) {return "invalid diagnostic encoding"}
	if message=="" {message="no provider stderr"}
	if truncated {message+=" [diagnostic truncated]"}
	return message
}
