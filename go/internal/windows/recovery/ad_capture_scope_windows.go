// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADCaptureScopeCandidate is a deterministic projection of observed scope,
// not an approved profile or a complete source/storage safety assertion.
// The nested observations deliberately retain exact path spelling.
type ADCaptureScopeCandidate struct {
	Schema string `json:"schema"`
	Host string `json:"host"`
	DomainGUID string `json:"domain_guid"`
	DomainSID string `json:"domain_sid"`
	DomainDNS string `json:"domain_dns"`
	ForestDNS string `json:"forest_dns"`
	OSBuild uint32 `json:"os_build"`
	WriterMetadata []json.RawMessage `json:"writer_metadata"`
	SnapshotExclusions []json.RawMessage `json:"snapshot_exclusions"`
	SourceRoots []ADWriterPathObservation `json:"source_roots"`
	ConfiguredPaths []adScopePath `json:"configured_paths"`
	SourceVolumes []string `json:"source_volumes"`
	Mounts []ADMountVolumeObservation `json:"mounts"`
	Junctions []ADJunctionObservation `json:"junctions"`
	DNSPartitions []string `json:"dns_partitions"`
	Services []ad.ADServiceObservation `json:"services"`
	RegistryRequirements []ad.ADRegistryRequirement `json:"registry_requirements"`
	DNS *ADDNSObservation `json:"dns,omitempty"`
	DNSState string `json:"dns_state"`
	Destination *adScopeDestination `json:"destination,omitempty"`
}

type adScopePath struct {
	Role string `json:"role"`
	Path ADWriterPathObservation `json:"path"`
	State string `json:"state"`
}

type adScopeDestination struct {
	Drive string `json:"drive"`
	VolumeGUID string `json:"volume_guid"`
	DiskNumber uint32 `json:"disk_number"`
	FileSystem string `json:"file_system"`
	CapacityBytes uint64 `json:"capacity_bytes"`
	MinimumAvailableBytes uint64 `json:"minimum_available_bytes"`
	Layout DiskLayout `json:"layout"`
	Sources []Target `json:"sources"`
	SourceLayouts []DiskLayout `json:"source_layouts"`
}

// sortedADScopeJSON sorts a set of structured records by their exact
// serialized bytes. Keep duplicates rather than silently collapsing them.
func sortedADScopeJSON[T any](rows []T)([]json.RawMessage,error){
	out:=make([]json.RawMessage,0,len(rows))
	for _,r:=range rows{
		b,err:=json.Marshal(r)
		if err!=nil{return nil,err}
		out=append(out,b)
	}
	sort.Slice(out,func(i,j int)bool{return string(out[i])<string(out[j])})
	return out,nil
}

func adScopeSorted[T any](rows []T,key func(T)string)[]T{
	out:=append([]T{},rows...)
	sort.Slice(out,func(i,j int)bool{return key(out[i])<key(out[j])})
	return out
}

func adScopePathProjection(p ADWriterPathObservation)ADWriterPathObservation{
	p.Diagnostic=""
	return p
}

func adScopeWriterProjection(w ad.VSSWriterObservation)(json.RawMessage,error){
	if w.Details==nil{return nil,fmt.Errorf("selected writer metadata missing")}
	d:=w.Details
	in,err:=sortedADScopeJSON(d.IncludeFileSets)
	if err!=nil{return nil,err}
	ex,err:=sortedADScopeJSON(d.ExcludeFileSets)
	if err!=nil{return nil,err}
	alt,err:=sortedADScopeJSON(d.AlternateMappings)
	if err!=nil{return nil,err}
	components:=make([]json.RawMessage,0,len(d.Components))
	for _,c:=range d.Components{
		files,err:=sortedADScopeJSON(c.FileSets)
		if err!=nil{return nil,err}
		deps,err:=sortedADScopeJSON(c.Dependencies)
		if err!=nil{return nil,err}
		// Copy metadata before separating unordered declaration lists.
		c.FileSets=nil
		c.Dependencies=nil
		b,err:=json.Marshal(struct{
			Component ad.VSSComponentObservation
			Files,Dependencies []json.RawMessage
		}{c,files,deps})
		if err!=nil{return nil,err}
		components=append(components,b)
	}
	sort.Slice(components,func(i,j int)bool{return string(components[i])<string(components[j])})
	return json.Marshal(struct{
		Class string
		BackupSchema uint32
		RestoreMethod uint32
		RestoreService string
		UserProcedurePresent bool
		WriterRestore uint32
		RebootRequired bool
		Includes,Excludes,AlternateMappings,Components []json.RawMessage
	}{strings.ToLower(w.WriterID),w.BackupSchema,d.RestoreMethod,d.RestoreService,d.UserProcedurePresent,d.WriterRestore,d.RebootRequired,in,ex,alt,components})
}

// BuildADCaptureScopeCandidate excludes timestamps, writer instance IDs,
// volatile file matches, service runtime state, free-space values and
// diagnostic text. These are separate live prerequisites, never waived
// by a digest match. Preserve DNS forwarder order and exact path spelling.
func BuildADCaptureScopeCandidate(contract ADCaptureContract)(ADCaptureScopeCandidate,string,error){
	var out ADCaptureScopeCandidate
	c:=contract.Preview.Boundary.Candidate
	id:=c.Host
	host:=strings.ToLower(id.Hostname)
	if !strings.Contains(host,"."){host+="."+strings.ToLower(id.DomainDNS)}
	if !sameADObservationHost(id,contract.Services.Host)||!adCaptureHost(host)||
		!nonzeroUUID(strings.ToLower(id.DomainGUID),false)||!adDomainSID(c.DomainSID)||len(c.SelectedWriters)==0{
		return out,"",fmt.Errorf("incomplete or mismatched AD scope identity")
	}
	out=ADCaptureScopeCandidate{
		Schema:"guidon.ad_capture_scope_candidate.v1",Host:host,DomainGUID:strings.ToLower(id.DomainGUID),
		DomainSID:c.DomainSID,DomainDNS:strings.ToLower(id.DomainDNS),ForestDNS:strings.ToLower(id.ForestDNS),
		OSBuild:id.OSBuild,DNSState:contract.Services.DNSState,DNS:contract.Services.DNS,
		WriterMetadata:make([]json.RawMessage,0),SnapshotExclusions:make([]json.RawMessage,0),
		SourceRoots:make([]ADWriterPathObservation,0),ConfiguredPaths:make([]adScopePath,0),
	}
	for _,w:=range c.SelectedWriters{
		b,err:=adScopeWriterProjection(w)
		if err!=nil{return out,"",err}
		out.WriterMetadata=append(out.WriterMetadata,b)
	}
	sort.Slice(out.WriterMetadata,func(i,j int)bool{return string(out.WriterMetadata[i])<string(out.WriterMetadata[j])})
	for _,w:=range c.SnapshotExclusionWriters{
		sets,err:=sortedADScopeJSON(w.FileSets)
		if err!=nil{return out,"",err}
		b,err:=json.Marshal(struct{Class,State string;Sets []json.RawMessage}{strings.ToLower(w.WriterID),w.State,sets})
		if err!=nil{return out,"",err}
		out.SnapshotExclusions=append(out.SnapshotExclusions,b)
	}
	sort.Slice(out.SnapshotExclusions,func(i,j int)bool{return string(out.SnapshotExclusions[i])<string(out.SnapshotExclusions[j])})
	for _,p:=range c.RootObservations{out.SourceRoots=append(out.SourceRoots,adScopePathProjection(p))}
	out.SourceRoots=adScopeSorted(out.SourceRoots,func(p ADWriterPathObservation)string{return p.DeclaredPath})
	for _,p:=range c.ConfiguredPaths{out.ConfiguredPaths=append(out.ConfiguredPaths,adScopePath{p.Role,adScopePathProjection(p.Path),p.State})}
	out.ConfiguredPaths=adScopeSorted(out.ConfiguredPaths,func(p adScopePath)string{return p.Role})
	out.SourceVolumes=adScopeSorted(c.ObservedVolumes,func(s string)string{return s})
	out.DNSPartitions=adScopeSorted(c.DNSPartitionsExamined,func(s string)string{return s})
	out.Mounts=adScopeSorted(contract.Preview.Boundary.VolumeMounts,func(m ADMountVolumeObservation)string{return m.VolumeGUID})
	for i:=range out.Mounts{
		m:=&out.Mounts[i]
		m.Diagnostic=""
		m.Folders=adScopeSorted(m.Folders,func(f ADMountedFolder)string{return f.RelativePath})
		for j:=range m.Folders{m.Folders[j].Diagnostic=""}
	}
	out.Junctions=adScopeSorted(contract.Preview.Junctions,func(j ADJunctionObservation)string{return j.Path})
	for i:=range out.Junctions{out.Junctions[i].Diagnostic=""}
	out.Services=adScopeSorted(contract.Services.Services,func(s ad.ADServiceObservation)string{return s.Name})
	for i:=range out.Services{
		s:=&out.Services[i]
		// Installed-role observation is material; transient SCM state is
		// independently checked at execution time. Unknown is not installed.
		switch s.State{case "not_installed","unavailable":default:s.State="service_present"}
		s.NativeState=0
		s.Diagnostic=""
	}
	out.RegistryRequirements=adScopeSorted(contract.Services.RegistryRequirements,func(k ad.ADRegistryRequirement)string{return k.Key})
	for i:=range out.RegistryRequirements{out.RegistryRequirements[i].Diagnostic=""}
	if d:=contract.Destination;d!=nil{
		t:=d.Target
		out.Destination=&adScopeDestination{
			Drive:t.Drive,VolumeGUID:t.VolumeGUID,DiskNumber:t.DiskNumber,FileSystem:t.FileSystem,
			CapacityBytes:t.CapacityBytes,MinimumAvailableBytes:d.MinimumAvailableBytes,
			Layout:adScopeLayout(d.Layout),
			Sources:adScopeSorted(d.ObservedSourceVolumes,func(t Target)string{return t.VolumeGUID}),
			SourceLayouts:append([]DiskLayout{},d.ObservedSourceLayouts...),
		}
		for i:=range out.Destination.Sources{
			out.Destination.Sources[i].FreeBytes=0
			out.Destination.Sources[i].AvailableBytes=0
		}
		for i:=range out.Destination.SourceLayouts{out.Destination.SourceLayouts[i]=adScopeLayout(out.Destination.SourceLayouts[i])}
		sort.Slice(out.Destination.SourceLayouts,func(i,j int)bool{return out.Destination.SourceLayouts[i].DiskNumber<out.Destination.SourceLayouts[j].DiskNumber})
	}
	b,err:=json.Marshal(out)
	if err!=nil{return out,"",err}
	return out,digest(b),nil
}

func adScopeLayout(l DiskLayout)DiskLayout{
	l.Partitions=append([]Partition{},l.Partitions...)
	sort.Slice(l.Partitions,func(i,j int)bool{return l.Partitions[i].Number<l.Partitions[j].Number})
	return l
}

// matchADCaptureScopeCandidate checks the exact draft projection and the
// supplied worker observation. This helper is not an execution gate:
// approved profile, native token observation, current signatures, replay,
// consistency, ownership and remaining safety checks must be established.
func matchADCaptureScopeCandidate(job ADCaptureJob,contract ADCaptureContract,worker WorkerIdentity,reviewedProfileSHA256 string)error{
	scope,hash,err:=BuildADCaptureScopeCandidate(contract)
	if err!=nil{return err}
	if !validDigest(reviewedProfileSHA256)||job.ProfileSHA256!=reviewedProfileSHA256||job.ScopeSHA256!=hash||
		job.Host!=scope.Host||job.DomainGUID!=scope.DomainGUID||job.DomainSID!=scope.DomainSID||
		worker.SID!=job.WorkerSID||worker.Account==""||!worker.ServiceTokenGroup||!worker.BackupPrivilegePresent{
		return fmt.Errorf("AD profile, scope, host or worker binding mismatch")
	}
	d:=scope.Destination
	if d==nil||!strings.EqualFold(d.VolumeGUID,job.DestinationVolumeGUID)||d.Layout.DiskID!=job.DestinationDiskID||
		strings.TrimSuffix(d.Drive,"\\")!=job.DestinationDrive||d.MinimumAvailableBytes!=job.MinimumAvailableBytes{
		return fmt.Errorf("AD destination binding mismatch")
	}
	return nil
}
