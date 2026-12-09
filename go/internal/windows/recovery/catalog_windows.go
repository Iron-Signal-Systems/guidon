// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// Fixed provider query, typed destination supplied via environment, not
// PowerShell interpolation. Queries only the specified local backup catalog.
const catalogQuery=`$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
Import-Module -Name (Join-Path $PSHOME 'Modules\WindowsServerBackup\WindowsServerBackup.psd1') -ErrorAction Stop
$t=WindowsServerBackup\New-WBBackupTarget -VolumePath $env:GUIDON_CATALOG_DRIVE
$sets=@(WindowsServerBackup\Get-WBBackupSet -BackupTarget $t -MachineName $env:GUIDON_CATALOG_MACHINE)
$rows=@(foreach ($s in $sets) {
    foreach ($name in @('VersionId','BackupSetId','SnapshotId','BackupTime','RecoverableItems','VssBackupOption','Volume')) {
        if ($null -eq $s.PSObject.Properties[$name] -or $null -eq $s.$name) { throw "Missing WBBackupSet property: $name" }
    }
    if ($s.BackupTime -isnot [datetime]) { throw 'BackupTime is not DateTime' }
    $volumes=@(foreach ($v in $s.Volume) {
        if ($null -eq $v.PSObject.Properties['MountPoint']) { throw 'Missing backup volume MountPoint' }
        [string]$v.MountPoint
    })
    [pscustomobject]@{
        version_id=[string]$s.VersionId
        backup_set_id=([guid]$s.BackupSetId).ToString('D')
        snapshot_id=([guid]$s.SnapshotId).ToString('D')
        backup_utc=$s.BackupTime.ToUniversalTime().ToString('o',[Globalization.CultureInfo]::InvariantCulture)
        recovery_types=@(([string]$s.RecoverableItems).Split(',') | ForEach-Object { $_.Trim() })
        vss_option=[string]$s.VssBackupOption
        volumes=$volumes
    }
})
ConvertTo-Json -InputObject $rows -Depth 5 -Compress
`

// InspectLocalCatalog is read-only and does not require a fresh destination.
// It can inspect the existing manually created native safety backup.
func InspectLocalCatalog(drive,volume string) (CatalogObservation,error) {
	var o CatalogObservation
	root,err:=driveRoot(drive)
	if err!=nil {return o,err}
	if err:=ValidateVolumeRoot(volume);err!=nil {return o,err}
	expected,_:=guidRoot(volume)
	check:=func() error {
		got,err:=volumeGUID(root)
		if err!=nil {return err}
		if !strings.EqualFold(got,expected) {return fmt.Errorf("catalog destination GUID changed")}
		return nil
	}
	if err:=check();err!=nil {return o,err}
	id,err:=ad.DiscoverLocal()
	if err!=nil {return o,err}
	machine:=strings.Split(id.Hostname,".")[0]
	if machine=="" {return o,fmt.Errorf("missing local machine name")}
	dir,err:=backupSystemDirectory()
	if err!=nil {return o,err}
	ctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute)
	defer cancel()
	cmd:=exec.CommandContext(ctx,filepath.Join(dir,"WindowsPowerShell","v1.0","powershell.exe"),"-NoLogo","-NoProfile","-NonInteractive","-Command",catalogQuery)
	cmd.Dir=dir
	for _,v:=range os.Environ() {
		u:=strings.ToUpper(v)
		if !strings.HasPrefix(u,"GUIDON_CATALOG_DRIVE=") && !strings.HasPrefix(u,"GUIDON_CATALOG_MACHINE=") {cmd.Env=append(cmd.Env,v)}
	}
	cmd.Env=append(cmd.Env,"GUIDON_CATALOG_DRIVE="+root[:2],"GUIDON_CATALOG_MACHINE="+machine)
	var stdout,stderr boundedOutput
	cmd.Stdout=&stdout;cmd.Stderr=&stderr
	if err:=cmd.Run();err!=nil {return o,fmt.Errorf("WSB target catalog query: %w",err)}
	if stdout.overflow || stderr.overflow || stderr.buf.Len()!=0 {return o,fmt.Errorf("incomplete or diagnostic catalog output")}
	sets,err:=decodeCatalog(stdout.buf.Bytes())
	if err!=nil {return o,err}
	if err:=check();err!=nil {return o,err}
	o=CatalogObservation{DestinationGUID:expected,Machine:machine,Sets:sets,ObservedUTC:time.Now().UTC()}
	return o,nil
}
