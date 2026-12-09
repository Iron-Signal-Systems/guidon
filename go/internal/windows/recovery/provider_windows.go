// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const maxProviderOutput=64<<10

// The documented WSB provider query is a fixed, read-only command. No user
// strings are interpolated, no profiles load, and no shell is exposed.
const criticalQuery=`$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
Import-Module -Name (Join-Path $PSHOME 'Modules\WindowsServerBackup\WindowsServerBackup.psd1') -ErrorAction Stop
$ids=@(WindowsServerBackup\Get-WBVolume -CriticalVolumes | ForEach-Object {
    # WBVolume MountPoint is the volume GUID path, including unlettered
    # volumes. Do not use MountPath (a mutable drive/mount path).
    $property=$_.PSObject.Properties['MountPoint']
    if ($null -eq $property) { throw 'WBVolume MountPoint unavailable' }
    $id=[string]$property.Value
    if ([string]::IsNullOrWhiteSpace($id)) { throw 'WBVolume MountPoint empty' }
    $id
})
ConvertTo-Json -InputObject $ids -Compress
`

type boundedOutput struct {
	buf bytes.Buffer
	overflow bool
}

func (b *boundedOutput) Write(p []byte) (int,error) {
	// Drain even after the bound, avoiding a blocked child. Never accept
	// truncated output as complete provider evidence.
	original:=len(p)
	room:=maxProviderOutput-b.buf.Len()
	if len(p)>room {b.overflow=true;p=p[:room]}
	_,err:=b.buf.Write(p)
	if err!=nil {return 0,err}
	return original,nil
}

func providerCriticalVolumes() ([]Target,error) {
	dir,err:=backupSystemDirectory()
	if err!=nil {return nil,err}
	ctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute)
	defer cancel()
	cmd:=exec.CommandContext(ctx,filepath.Join(dir,"WindowsPowerShell","v1.0","powershell.exe"),"-NoLogo","-NoProfile","-NonInteractive","-Command",criticalQuery)
	cmd.Dir=dir
	var stdout,stderr boundedOutput
	cmd.Stdout=&stdout
	cmd.Stderr=&stderr
	if err:=cmd.Run();err!=nil {return nil,fmt.Errorf("WSB critical-volume query: %w: %s",err,stderr.buf.String())}
	if stdout.overflow || stderr.overflow || stderr.buf.Len()!=0 {return nil,fmt.Errorf("incomplete or diagnostic WSB provider output")}
	ids,err:=decodeCriticalIDs(stdout.buf.Bytes())
	if err!=nil {return nil,err}
	out:=make([]Target,0,len(ids))
	for _,g:=range ids {
		// Critical EFI/system volumes can be unlettered or non-NTFS.
		// Do not apply the NTFS destination profile to these sources.
		disk,err:=singleDisk(g)
		if err!=nil {return nil,fmt.Errorf("provider volume %s: %w",g,err)}
		out=append(out,Target{VolumeGUID:g,DiskNumber:disk})
	}
	return out,nil
}

func decodeCriticalIDs(raw []byte) ([]string,error) {
	if len(raw)==0 || len(raw)>maxProviderOutput {return nil,fmt.Errorf("invalid provider output size")}
	d:=json.NewDecoder(bytes.NewReader(raw))
	var ids []string
	if err:=d.Decode(&ids);err!=nil {return nil,fmt.Errorf("provider volume JSON: %w",err)}
	if _,err:=d.Token();err!=io.EOF {return nil,fmt.Errorf("trailing provider output")}
	if len(ids)==0 || len(ids)>256 {return nil,fmt.Errorf("invalid provider volume count")}
	seen:=map[string]bool{}
	for i,id:=range ids {
		// Some provider versions omit the trailing slash.
		if len(id)==48 && strings.HasSuffix(id,"}") {id+=`\`}
		g,err:=guidRoot(id)
		if err!=nil || len(id)!=49 || seen[g] {return nil,fmt.Errorf("invalid or duplicate provider volume ID %q",id)}
		ids[i]=g
		seen[g]=true
	}
	return ids,nil
}
