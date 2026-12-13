// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import "testing"

func TestADComponentCandidateCoverage(t *testing.T){
	c:=ADRecoveryScopeCandidate{DeclaredSets:[]ADDeclaredFileSet{
		{WriterID:adNTDSCoverageWriter},{WriterID:adRegistryCoverageWriter},{WriterID:adDFSRWriterClass},
	},ConfiguredPaths:[]ADPathCorrelation{{Role:"DSA Database file",Path:ADWriterPathObservation{ResolvedPath:candidateVolume+"AD\\ntds.dit",State:"root_volume_observed"}}}}
	p:=adSnapshotCapturePlan{State:"observed_inventory_accounted_coverage_unverified"}
	var entries []adManifestEntry
	add:=func(path string,owner uint32){
		p.Objects=append(p.Objects,adSnapshotObjectPlan{Path:path,Kind:"file",Declarations:[]uint32{owner}})
		entries=append(entries,adManifestEntry{Source:path,Kind:"file",Declarations:[]uint32{owner},SizeBytes:1})
	}
	add(candidateVolume+"AD\\ntds.dit",0)
	for _,n:=range []string{"SYSTEM","SECURITY","SAM","SOFTWARE","DEFAULT"}{add(candidateVolume+"Config\\"+n,1)}
	add(candidateVolume+"SYSVOL\\gpt.ini",2)
	out,err:=assessADCapturedComponents(c,p,entries)
	if err!=nil||out.FilesystemObjects!=7||out.NTDSDatabaseState!="configured_database_file_accounted"||len(out.Review)==0{t.Fatalf("coverage %+v %v",out,err)}
	entries[0].SizeBytes=0
	if _,err:=assessADCapturedComponents(c,p,entries);err==nil{t.Fatal("empty NTDS database accepted")}
	entries[0].SizeBytes=1
	entries[1].SizeBytes=0
	if _,err:=assessADCapturedComponents(c,p,entries);err==nil{t.Fatal("missing core hive accepted")}
}
