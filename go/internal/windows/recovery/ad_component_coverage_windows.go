// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"sort"
	"strings"
)

const adNTDSCoverageWriter="b2014c9e-8711-4c5c-a5a9-3cf384484757"
const adRegistryCoverageWriter="afbab4a2-367d-4d15-a586-71dbb18f8485"

type adCaptureCoverageReport struct{
	State string `json:"state"`
	FilesystemObjects int `json:"filesystem_objects"`
	DeclarationCounts []uint32 `json:"declaration_object_counts"`
	NTDSDatabaseState string `json:"ntds_database_state"`
	RegistryHiveState string `json:"registry_hive_state"`
	SYSVOLState string `json:"sysvol_state"`
	Review []string `json:"review"`
}

// Account for actual observed files and their declaration owners. A
// configured database path must be captured as a nonempty file, not merely
// share a parent with a writer declaration. This is a candidate report:
// directory service completeness and restore behavior are not inferred.
func assessADCapturedComponents(c ADRecoveryScopeCandidate,p adSnapshotCapturePlan,entries []adManifestEntry)(out adCaptureCoverageReport,err error){
	out.State="candidate_component_coverage_review_required"
	if err:=matchADSnapshotManifest(p,entries);err!=nil{return out,err}
	if len(c.DeclaredSets)==0||len(c.DeclaredSets)>65536{return out,fmt.Errorf("missing selected declaration scope")}
	out.DeclarationCounts=make([]uint32,len(c.DeclaredSets))
	byPath:=map[string]adManifestEntry{}
	for _,e:=range entries{
		switch e.Kind{case "file","directory","reparse":default:continue}
		byPath[e.Source]=e
		out.FilesystemObjects++
		for _,i:=range e.Declarations{
			if int(i)>=len(c.DeclaredSets){return out,fmt.Errorf("manifest refers to unknown declaration")}
			if e.Kind!="directory"{out.DeclarationCounts[i]++}
		}
	}
	for _,n:=range out.DeclarationCounts{if n==0{return out,fmt.Errorf("selected declaration has no captured leaf")}}
	hasOwner:=func(e adManifestEntry,class string)bool{
		for _,i:=range e.Declarations{if c.DeclaredSets[i].WriterID==class{return true}}
		return false
	}
	dbCount:=0
	for _,x:=range c.ConfiguredPaths{
		if x.Role!="DSA Database file"{continue}
		dbCount++
		e,ok:=byPath[x.Path.ResolvedPath]
		if x.Path.State!="root_volume_observed"||!ok||e.Kind!="file"||e.SizeBytes==0||!hasOwner(e,adNTDSCoverageWriter){
			return out,fmt.Errorf("configured NTDS database not captured with NTDS writer ownership")
		}
	}
	if dbCount!=1{return out,fmt.Errorf("exact configured NTDS database path required")}
	out.NTDSDatabaseState="configured_database_file_accounted"
	// Require the five core machine hive files among Registry writer
	// declarations, using file names, not hardcoded source directories.
	// Other declared hives are covered by declaration accounting above.
	required:=map[string]bool{"SYSTEM":false,"SECURITY":false,"SAM":false,"SOFTWARE":false,"DEFAULT":false}
	for _,e:=range byPath{
		if e.Kind!="file"||e.SizeBytes==0||!hasOwner(e,adRegistryCoverageWriter){continue}
		_,name,err:=splitADNativeFile(e.Source)
		if err!=nil{return out,err}
		key:=strings.ToUpper(name)
		if _,ok:=required[key];ok{required[key]=true}
	}
	for name,ok:=range required{if !ok{return out,fmt.Errorf("required Registry writer hive absent: %s",name)}}
	out.RegistryHiveState="core_hive_files_accounted_restore_unverified"
	for _,e:=range byPath{
		if e.Kind=="file"&&hasOwner(e,adDFSRWriterClass){out.SYSVOLState="dfsr_declared_file_data_accounted";break}
	}
	if out.SYSVOLState==""{return out,fmt.Errorf("no captured DFSR file data")}
	out.Review=append([]string{},p.Review...)
	out.Review=append(out.Review,"DNS zone data and full configuration coverage unverified",
		"registry and directory service restoration compatibility unverified",
		"DFSR authoritative recovery behavior unverified")
	sort.Strings(out.Review)
	return out,nil
}
