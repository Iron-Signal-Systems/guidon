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
	"net/netip"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// DNS management uses the documented DnsServer provider, not undocumented
// DNS RPC interfaces or localized command output. The query is fixed and
// read-only. No caller input, remote target or arbitrary script is accepted.
// https://learn.microsoft.com/powershell/module/dnsserver/get-dnsserverzone
// https://learn.microsoft.com/powershell/module/dnsserver/get-dnsserverforwarder
// https://learn.microsoft.com/powershell/module/dnsserver/get-dnsserverrecursion
const adDNSQuery = `
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$stage='module_import'
try {
Import-Module -Name (Join-Path $PSHOME 'Modules\DnsServer\DnsServer.psd1') -ErrorAction Stop
function Require-Property($Object,$Name) {
    $p=$Object.PSObject.Properties[$Name]
    if ($null -eq $p -or $null -eq $p.Value) { throw "Required DNS provider property unavailable: $Name" }
    $p.Value
}
$stage='zone_inventory'
$zones=@(foreach ($z in @(DnsServer\Get-DnsServerZone)) {
    $file=$z.PSObject.Properties['ZoneFile']
    [pscustomobject]@{
        name=[string](Require-Property $z 'ZoneName')
        type=[string](Require-Property $z 'ZoneType')
        directory_integrated=[bool](Require-Property $z 'IsDsIntegrated')
        auto_created=[bool](Require-Property $z 'IsAutoCreated')
        reverse_lookup=[bool](Require-Property $z 'IsReverseLookupZone')
        zone_file=$(if ($null -ne $file -and $null -ne $file.Value) { [string]$file.Value } else { $null })
    }
})
$stage='forwarders'
$f=@(DnsServer\Get-DnsServerForwarder)
$stage='recursion'
$r=@(DnsServer\Get-DnsServerRecursion)
$stage='provider_shape'
if ($f.Count -ne 1 -or $r.Count -ne 1) { throw 'Unexpected DNS settings object count' }
if ($null -eq $f[0].PSObject.Properties['IPAddress']) { throw 'Forwarder IPAddress property unavailable' }
$ips=@(foreach ($ip in $f[0].IPAddress) { if ($null -ne $ip) { [string]$ip } })
ConvertTo-Json -InputObject ([pscustomobject]@{
    zones=$zones
    forwarders=$ips
    use_root_hint=[bool](Require-Property $f[0] 'UseRootHint')
    recursion_enabled=[bool](Require-Property $r[0] 'Enable')
}) -Depth 5 -Compress
} catch {
    $category=[int]$_.CategoryInfo.Category
    $hr='{0:X8}' -f $_.Exception.HResult
    [Console]::Error.WriteLine(('DNS_STAGE={0} CATEGORY={1} HRESULT={2}' -f $stage,$category,$hr))
    exit 1
}
`

// ADDNSZoneObservation is provider metadata, not a zone export or a record backup.
type ADDNSZoneObservation struct {
	Name string `json:"name"`
	Type string `json:"type"`
	DirectoryIntegrated *bool `json:"directory_integrated"`
	AutoCreated *bool `json:"auto_created"`
	ReverseLookup *bool `json:"reverse_lookup"`
	ZoneFile *string `json:"zone_file"`
	RecoveryRequirement string `json:"recovery_requirement"`
}

// ADDNSObservation separates local server configuration from directory zones.
type ADDNSObservation struct {
	Zones []ADDNSZoneObservation `json:"zones"`
	Forwarders []string `json:"forwarders"`
	UseRootHint *bool `json:"use_root_hint"`
	RecursionEnabled *bool `json:"recursion_enabled"`
	State string `json:"state"`
	CoverageState string `json:"coverage_state"`
}

var adDNSDiagnosticPattern=regexp.MustCompile(`^DNS_STAGE=(module_import|zone_inventory|forwarders|recursion|provider_shape) CATEGORY=[0-9]{1,3} HRESULT=[0-9A-F]{8}// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// DNS management uses the documented DnsServer provider, not undocumented
// DNS RPC interfaces or localized command output. The query is fixed and
// read-only. No caller input, remote target or arbitrary script is accepted.
// https://learn.microsoft.com/powershell/module/dnsserver/get-dnsserverzone
// https://learn.microsoft.com/powershell/module/dnsserver/get-dnsserverforwarder
// https://learn.microsoft.com/powershell/module/dnsserver/get-dnsserverrecursion
const adDNSQuery = `
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$stage='module_import'
try {
Import-Module -Name (Join-Path $PSHOME 'Modules\DnsServer\DnsServer.psd1') -ErrorAction Stop
function Require-Property($Object,$Name) {
    $p=$Object.PSObject.Properties[$Name]
    if ($null -eq $p -or $null -eq $p.Value) { throw "Required DNS provider property unavailable: $Name" }
    $p.Value
}
$stage='zone_inventory'
$zones=@(foreach ($z in @(DnsServer\Get-DnsServerZone)) {
    $file=$z.PSObject.Properties['ZoneFile']
    [pscustomobject]@{
        name=[string](Require-Property $z 'ZoneName')
        type=[string](Require-Property $z 'ZoneType')
        directory_integrated=[bool](Require-Property $z 'IsDsIntegrated')
        auto_created=[bool](Require-Property $z 'IsAutoCreated')
        reverse_lookup=[bool](Require-Property $z 'IsReverseLookupZone')
        zone_file=$(if ($null -ne $file -and $null -ne $file.Value) { [string]$file.Value } else { $null })
    }
})
$stage='forwarders'
$f=@(DnsServer\Get-DnsServerForwarder)
$stage='recursion'
$r=@(DnsServer\Get-DnsServerRecursion)
$stage='provider_shape'
if ($f.Count -ne 1 -or $r.Count -ne 1) { throw 'Unexpected DNS settings object count' }
if ($null -eq $f[0].PSObject.Properties['IPAddress']) { throw 'Forwarder IPAddress property unavailable' }
$ips=@(foreach ($ip in $f[0].IPAddress) { if ($null -ne $ip) { [string]$ip } })
ConvertTo-Json -InputObject ([pscustomobject]@{
    zones=$zones
    forwarders=$ips
    use_root_hint=[bool](Require-Property $f[0] 'UseRootHint')
    recursion_enabled=[bool](Require-Property $r[0] 'Enable')
}) -Depth 5 -Compress
} catch {
    $category=[int]$_.CategoryInfo.Category
    $hr='{0:X8}' -f $_.Exception.HResult
    [Console]::Error.WriteLine(('DNS_STAGE={0} CATEGORY={1} HRESULT={2}' -f $stage,$category,$hr))
    exit 1
}
`

// ADDNSZoneObservation is provider metadata, not a zone export or a record backup.
type ADDNSZoneObservation struct {
	Name string `json:"name"`
	Type string `json:"type"`
	DirectoryIntegrated *bool `json:"directory_integrated"`
	AutoCreated *bool `json:"auto_created"`
	ReverseLookup *bool `json:"reverse_lookup"`
	ZoneFile *string `json:"zone_file"`
	RecoveryRequirement string `json:"recovery_requirement"`
}

// ADDNSObservation separates local server configuration from directory zones.
type ADDNSObservation struct {
	Zones []ADDNSZoneObservation `json:"zones"`
	Forwarders []string `json:"forwarders"`
	UseRootHint *bool `json:"use_root_hint"`
	RecursionEnabled *bool `json:"recursion_enabled"`
	State string `json:"state"`
	CoverageState string `json:"coverage_state"`
}

)
func validADDNSDiagnostic(s string)bool{return adDNSDiagnosticPattern.MatchString(s)}

func inspectADDNS() (ADDNSObservation,error) {
	var out ADDNSObservation
	dir,err:=backupSystemDirectory()
	if err!=nil{return out,err}
	ctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute)
	defer cancel()
	cmd:=exec.CommandContext(ctx,filepath.Join(dir,"WindowsPowerShell","v1.0","powershell.exe"),"-NoLogo","-NoProfile","-NonInteractive","-Command",adDNSQuery)
	cmd.Dir=dir
	cmd.WaitDelay=5*time.Second
	var stdout,stderr boundedOutput
	cmd.Stdout=&stdout
	cmd.Stderr=&stderr
	if err:=cmd.Run();err!=nil{
		if d:=strings.TrimSpace(stderr.buf.String());!stderr.overflow&&validADDNSDiagnostic(d){return out,fmt.Errorf("DNS management provider failed: %s",d)}
		return out,fmt.Errorf("DNS management provider failed: %w",err)
	}
	if stdout.overflow || stderr.overflow || stderr.buf.Len()!=0{return out,fmt.Errorf("incomplete or diagnostic DNS provider output")}
	return decodeADDNS(stdout.buf.Bytes())
}

func decodeADDNS(raw []byte) (ADDNSObservation,error) {
	var out ADDNSObservation
	if len(raw)==0 || len(raw)>maxProviderOutput{return out,fmt.Errorf("invalid DNS provider output size")}
	d:=json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err:=d.Decode(&out);err!=nil{return ADDNSObservation{},err}
	if _,err:=d.Token();err!=io.EOF{return ADDNSObservation{},fmt.Errorf("trailing DNS provider output")}
	if out.Zones==nil || out.Forwarders==nil || out.UseRootHint==nil || out.RecursionEnabled==nil ||
		len(out.Zones)>4096 || len(out.Forwarders)>256 || out.State!="" || out.CoverageState!="" {
		return ADDNSObservation{},fmt.Errorf("missing or invalid DNS provider fields")
	}
	seen:=make(map[string]bool)
	for i:=range out.Zones {
		z:=&out.Zones[i]
		key:=strings.ToLower(z.Name)
		if z.Name=="" || len(z.Name)>1024 || strings.ContainsRune(z.Name,0) || seen[key] ||
			z.DirectoryIntegrated==nil || z.AutoCreated==nil || z.ReverseLookup==nil || z.RecoveryRequirement!="" {
			return ADDNSObservation{},fmt.Errorf("invalid or duplicate DNS zone")
		}
		seen[key]=true
		switch strings.ToLower(z.Type) {
		case "primary","secondary","stub","forwarder":
		default:
			return ADDNSObservation{},fmt.Errorf("unknown DNS zone type %q",z.Type)
		}
		if z.ZoneFile!=nil && (len(*z.ZoneFile)>32768 || strings.ContainsRune(*z.ZoneFile,0)) {
			return ADDNSObservation{},fmt.Errorf("invalid DNS zone file declaration")
		}
		switch {
		case *z.AutoCreated:
			z.RecoveryRequirement="auto_created_zone_review"
		case *z.DirectoryIntegrated:
			z.RecoveryRequirement="directory_partition_and_dns_settings_review"
		case strings.EqualFold(z.Type,"forwarder"):
			z.RecoveryRequirement="conditional_forwarder_configuration_required"
		default:
			z.RecoveryRequirement="non_directory_zone_data_and_configuration_required"
		}
	}
	sort.Slice(out.Zones,func(i,j int)bool{return strings.ToLower(out.Zones[i].Name)<strings.ToLower(out.Zones[j].Name)})
	// Preserve configured forwarder order; it can affect resolution behavior.
	for _,s:=range out.Forwarders {
		if _,err:=netip.ParseAddr(s);err!=nil{return ADDNSObservation{},fmt.Errorf("invalid DNS forwarder address")}
	}
	out.State="dns_provider_configuration_observed"
	out.CoverageState="not_established"
	return out,nil
}
