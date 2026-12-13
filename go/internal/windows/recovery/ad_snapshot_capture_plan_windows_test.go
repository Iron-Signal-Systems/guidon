// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func testADCaptureInventory() ADSnapshotInventory{
	root:=candidateVolume+"Data"
	c:=ADRecoveryScopeCandidate{
		State:"candidate_only_coverage_unverified",
		SnapshotExclusionState:"observed_writers_enumerated_matching_unverified",
		DeclaredSets:[]ADDeclaredFileSet{
			{Set:ad.VSSFileSet{Path:"root",Filespec:"*",Recursive:true}},
			{Set:ad.VSSFileSet{Path:"root",Filespec:"ntds.dit"}},
		},
		RootObservations:[]ADWriterPathObservation{{DeclaredPath:"root",ResolvedPath:root,State:"root_volume_observed"}},
	}
	state:="snapshot_inventory_observed_coverage_unverified"
	p:=ADFilePreview{
		Boundary:ADRecoveryBoundaryObservation{Candidate:c,State:"mounted_folder_boundaries_observed"},
		State:state,CaptureState:"not_performed",
		Directories:[]ADPreviewDirectory{{0,root},{1,root},{0,root+"\\empty"}},
		Matches:[]ADPreviewMatch{
			{DeclarationIndex:0,Path:root+"\\ntds.dit",ExclusionState:"no_observed_exclusion_match"},
			{DeclarationIndex:1,Path:root+"\\ntds.dit",ExclusionState:"no_observed_exclusion_match"},
		},
	}
	return ADSnapshotInventory{Preview:p,State:state,CoverageState:"not_established",CaptureState:"not_performed"}
}

func TestADSnapshotPlanExactOwnership(t *testing.T){
	i:=testADCaptureInventory()
	p,err:=buildADSnapshotCapturePlan(i)
	if err!=nil||len(p.Objects)!=3{t.Fatalf("capture plan %+v %v",p,err)}
	var entries []adManifestEntry
	for _,o:=range p.Objects{
		if o.Path==candidateVolume+"Data\\ntds.dit"&&len(o.Declarations)!=2{t.Fatal("overlapping ownership lost")}
		entries=append(entries,adManifestEntry{Source:o.Path,Kind:o.Kind,Declarations:o.Declarations})
	}
	if err:=matchADSnapshotManifest(p,entries);err!=nil{t.Fatal(err)}
	if err:=matchADSnapshotManifest(p,entries[:len(entries)-1]);err==nil{t.Fatal("missing object accepted")}
	if err:=matchADSnapshotManifest(p,append(entries,entries[0]));err==nil{t.Fatal("duplicate object accepted")}
	entries[0].Declarations=[]uint32{99}
	if err:=matchADSnapshotManifest(p,entries);err==nil{t.Fatal("wrong declaration ownership accepted")}
}

func TestADSnapshotPlanRefusal(t *testing.T){
	for _,mutate:=range []func(*ADSnapshotInventory){
		func(i *ADSnapshotInventory){i.Preview.Matches[0].ExclusionState="exclusion_review_required"},
		func(i *ADSnapshotInventory){i.Preview.Matches[0].Path=candidateVolume+"Other\\ntds.dit"},
		func(i *ADSnapshotInventory){i.Preview.Matches=i.Preview.Matches[:1]},
		func(i *ADSnapshotInventory){i.Preview.Issues=[]ADPreviewIssue{{Reason:"native read failed"}}},
		func(i *ADSnapshotInventory){i.Preview.ReparseObjects=[]ADPreviewReparse{{0,candidateVolume+"Data\\unknown",adMountPointTag}}},
		func(i *ADSnapshotInventory){i.Preview.Boundary.State="boundary_review_required"},
	}{
		i:=testADCaptureInventory()
		mutate(&i)
		if _,err:=buildADSnapshotCapturePlan(i);err==nil{t.Fatal("incomplete or ambiguous inventory accepted")}
	}
}
