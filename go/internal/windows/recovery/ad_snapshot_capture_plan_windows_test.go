// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"encoding/json"
	"io"
	"os"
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

// Replay the production planner using an already reviewed live preview.
// This is deliberately a test-only adapter: live observations must never
// satisfy the production snapshot inventory or publication gates. It
// opens only the supplied JSON file, not any declared filesystem object.
func TestADReviewedLiveCapturePlan(t *testing.T){
	path:=os.Getenv("GUIDON_AD_REVIEWED_CONTRACT")
	if path==""{t.Skip("explicit reviewed contract required")}
	f,err:=os.Open(path)
	if err!=nil{t.Fatal(err)}
	defer f.Close()
	const limit=32<<20
	raw,err:=io.ReadAll(io.LimitReader(f,limit+1))
	if err!=nil||len(raw)==0||len(raw)>limit{t.Fatal("reviewed contract read or size failure")}
	if digest(raw)!=os.Getenv("GUIDON_AD_REVIEWED_CONTRACT_SHA256"){t.Fatal("reviewed contract byte digest mismatch")}
	var c ADCaptureContract
	if err:=json.Unmarshal(raw,&c);err!=nil{t.Fatal(err)}
	_,scope,err:=BuildADCaptureScopeCandidate(c)
	if err!=nil||scope!=c.ScopeCandidateSHA256||scope!=os.Getenv("GUIDON_AD_REVIEWED_SCOPE_SHA256"){t.Fatal("reviewed contract scope mismatch")}
	p:=c.Preview
	// Re-evaluate the reviewed match list using the corrected production
	// exclusion rules. The recorded DC16 writer exclusions are disjoint
	// from the selected file parents. If matching actually needs a native
	// directory query, this offline test must stop rather than guess.
	if err:=evaluateADPreviewExclusions(&p,newADPreviewScan(func(string,string,int)([]adPreviewEntry,error){
		t.Fatal("offline replay requires a native exclusion query")
		return nil,nil
	}));err!=nil{t.Fatal(err)}
	// Report declaration accounting before invoking the unchanged planner.
	// Only indices and counts are emitted; no source paths or ACLs.
	for i:=range p.Boundary.Candidate.DeclaredSets{
		var dirs,files,links,excluded int
		for _,d:=range p.Directories{if d.DeclarationIndex==i{dirs++}}
		for _,f:=range p.Matches{if f.DeclarationIndex==i{files++;if f.ExclusionState!="no_observed_exclusion_match"{excluded++}}}
		for _,r:=range p.ReparseObjects{if r.DeclarationIndex==i{links++}}
		t.Logf("DECLARATION index=%d directories=%d files=%d links=%d exclusion_review=%d",i,dirs,files,links,excluded)
	}
	t.Logf("PREVIEW_STATE=%s BOUNDARY_STATE=%s ISSUES=%d JUNCTIONS=%d",p.State,p.Boundary.State,len(p.Issues),len(p.Junctions))
	if p.State=="live_file_preview_observed"{p.State="snapshot_inventory_observed_coverage_unverified"}else if p.State=="live_file_preview_review_required"{p.State="snapshot_inventory_review_required"}else{t.Fatal("unexpected reviewed preview state")}
	plan,err:=buildADSnapshotCapturePlan(ADSnapshotInventory{Preview:p,State:p.State,CoverageState:"not_established",CaptureState:"not_performed"})
	if err!=nil{t.Fatalf("REVIEWED_LIVE_PLAN_REJECTED: %v",err)}
	t.Logf("REVIEWED_LIVE_PLAN_PASS objects=%d review_items=%d",len(plan.Objects),len(plan.Review))
}
