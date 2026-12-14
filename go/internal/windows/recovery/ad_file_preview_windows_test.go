// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"syscall"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADFileSpecValidation(t *testing.T) {
	for _,s:=range []string{"*","*.dit","edb?.log","file.txt"} {
		if err:=validateADFileSpec(s);err!=nil{t.Fatal(err)}
	}
	for _,s:=range []string{"","..","a\\b","C:foo","a/b","a\x00b"} {
		if validateADFileSpec(s)==nil{t.Fatalf("accepted %q",s)}
	}
}

func TestADPreviewNativeMatchesAndExclusions(t *testing.T) {
	root:=candidateVolume+"Data"
	sub:=root+"\\sub"
	ordinary:=uint32(0x20)
	dir:=uint32(syscall.FILE_ATTRIBUTE_DIRECTORY)
	link:=uint32(syscall.FILE_ATTRIBUTE_REPARSE_POINT)|dir
	b:=ADRecoveryBoundaryObservation{Candidate:ADRecoveryScopeCandidate{
		SnapshotExclusionState:"observed_writers_enumerated_matching_unverified",
		DeclaredSets:[]ADDeclaredFileSet{{WriterID:"a",InstanceID:"a",Set:ad.VSSFileSet{Path:"data",Filespec:"*.dit",Recursive:true}}},
		RootObservations:[]ADWriterPathObservation{{DeclaredPath:"data",ResolvedPath:root,VolumeGUID:candidateVolume,State:"root_volume_observed"}},
		SelectedWriters:[]ad.VSSWriterObservation{{WriterID:"a",InstanceID:"a",Details:&ad.VSSWriterDetails{ExcludeFileSets:[]ad.VSSFileSet{{Path:"data",Filespec:"skip.dit",Recursive:true}}}}},
		SnapshotExclusionWriters:[]ADSnapshotExclusionObservation{{WriterID:"other",InstanceID:"other",State:"snapshot_exclusions_observed",FileSets:[]ad.VSSFileSet{{Path:"data",Filespec:"global.dit",Recursive:true}}}},
	}}
	read:=func(path,spec string,limit int)([]adPreviewEntry,error){
		if path==root+"\\junction"{t.Fatal("traversed junction")}
		switch {
		case path==root && spec=="*.dit":
			return []adPreviewEntry{{Name:"keep.dit",Attributes:ordinary},{Name:"skip.dit",Attributes:ordinary}},nil
		case path==root && spec=="*":
			return []adPreviewEntry{{Name:"sub",Attributes:dir},{Name:"empty",Attributes:dir},{Name:"junction",Attributes:link,ReparseTag:0xa0000003}},nil
		case path==sub && spec=="*.dit":
			return []adPreviewEntry{{Name:"global.dit",Attributes:ordinary}},nil
		case path==root && spec=="skip.dit":
			return []adPreviewEntry{{Name:"skip.dit",Attributes:ordinary}},nil
		case path==sub && spec=="global.dit":
			return []adPreviewEntry{{Name:"global.dit",Attributes:ordinary}},nil
		default:return []adPreviewEntry{},nil
		}
	}
	out,err:=buildADFilePreview(b,func(s string)(string,error){return s,nil},func(s string)(string,string,error){t.Fatal("known root was resolved again");return "","",nil},read)
	if err!=nil || len(out.Matches)!=3 || len(out.Directories)!=3 || len(out.Issues)!=1 || len(out.Exclusions)!=2 || out.State!="live_file_preview_review_required" {
		t.Fatalf("preview: %+v %v",out,err)
	}
	if out.Matches[0].ExclusionState!="no_observed_exclusion_match" || len(out.Matches[1].ExclusionIndices)!=1 ||
		out.Matches[1].ExclusionIndices[0]!=0 || out.Matches[2].ExclusionState!="no_observed_exclusion_match" || len(out.Matches[2].ExclusionIndices)!=0 ||
		out.CoverageState!="not_established" || out.CaptureState!="not_performed" {
		t.Fatalf("exclusion evidence: %+v",out.Matches)
	}
}

func TestADPreviewNativeWildcardOnTemporaryDirectory(t *testing.T) {
	// The native Windows runtime test is restricted to synthetic temporary
	// files; no directory services or elevated access is required.
	testADPreviewNativeWildcard(t)
}

// Regression: optimizer paths may be unresolved or volume-relative, but
// only a same-writer backup exclusion can block a selected file. Unknown
// exclusion kinds and unresolved applicable writer exclusions still fail.
func TestADPreviewExclusionSemantics(t *testing.T){
	root:=candidateVolume+"Data"
	p:=ADFilePreview{Boundary:ADRecoveryBoundaryObservation{Candidate:ADRecoveryScopeCandidate{
		SnapshotExclusionState:"observed_writers_enumerated_matching_unverified",
		DeclaredSets:[]ADDeclaredFileSet{{InstanceID:"selected"}},
	}},Matches:[]ADPreviewMatch{{DeclarationIndex:0,Path:root+"\\keep.dit",ExclusionIndices:[]int{99}}},
	Exclusions:[]ADPreviewExclusion{
		{Kind:"snapshot_exclude",InstanceID:"optimizer",Root:ADWriterPathObservation{State:"root_unresolved"}},
		{Kind:"writer_exclude",InstanceID:"other",Root:ADWriterPathObservation{State:"root_unresolved"}},
	}}
	scan:=newADPreviewScan(func(string,string,int)([]adPreviewEntry,error){t.Fatal("unrelated exclusion queried");return nil,nil})
	if err:=evaluateADPreviewExclusions(&p,scan);err!=nil{t.Fatal(err)}
	if p.Matches[0].ExclusionState!="no_observed_exclusion_match"||len(p.Matches[0].ExclusionIndices)!=0{t.Fatal("unrelated exclusion blocked capture")}
	p.Exclusions[1].InstanceID="selected"
	if err:=evaluateADPreviewExclusions(&p,scan);err!=nil{t.Fatal(err)}
	if p.Matches[0].ExclusionState!="exclusion_review_required"{t.Fatal("unresolved same-writer exclusion accepted")}
	p.Exclusions[1].Kind="unknown"
	if err:=evaluateADPreviewExclusions(&p,scan);err==nil{t.Fatal("unknown exclusion kind accepted")}
}
