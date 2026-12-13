// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"strings"
	"testing"
	"syscall"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func testShadowSource()adShadowSource{
	return adShadowSource{VolumeGUID:candidateVolume,Device:`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7`,
		SetID:"11111111-1111-4111-8111-111111111111",SnapshotID:"22222222-2222-4222-8222-222222222222"}
}

func TestADShadowReaderNoLiveFallback(t *testing.T){
	s:=testShadowSource()
	checked:=[]string{}
	reads:=0
	r,err:=newADShadowReader([]adShadowSource{s},func(p string)error{
		checked=append(checked,p)
		if strings.HasSuffix(p,"\\link"){return errors.New("reparse boundary")}
		return nil
	},func(p,spec string,limit int)([]adPreviewEntry,error){
		reads++
		if p!=s.Device+"\\Data\\ordinary"{t.Fatalf("unexpected native read %q",p)}
		return nil,nil
	})
	if err!=nil{t.Fatal(err)}
	for _,p:=range []string{candidateVolume+"Data\\..\\Other",candidateVolume+"Data\\bad:stream",candidateVolume+"Data\\link\\child",`C:\Windows`,`\\?\Volume{33333333-3333-4333-8333-333333333333}\Data`}{
		if _,err:=r.directory(p,"*",10);err==nil{t.Fatalf("unsafe source accepted %q",p)}
	}
	if reads!=0{t.Fatal("unsafe read occurred")}
	if _,err:=r.directory(candidateVolume+"Data\\ordinary","*",10);err!=nil{t.Fatal(err)}
	n:=len(checked)
	if _,err:=r.directory(candidateVolume+"Data\\ordinary","*",10);err!=nil{t.Fatal(err)}
	if len(checked)!=n||reads!=2{t.Fatal("ancestor cache not reused")}
}

func TestADSnapshotInventoryUsesShadowMatches(t *testing.T){
	s:=testShadowSource()
	r,err:=newADShadowReader([]adShadowSource{s},func(string)error{return nil},func(p,spec string,limit int)([]adPreviewEntry,error){
		if !strings.HasPrefix(p,s.Device+"\\"){t.Fatal("live path read")}
		if strings.HasSuffix(p,"\\Data"){return []adPreviewEntry{{Name:"snapshot.dit",Attributes:0x20},{Name:"empty",Attributes:syscall.FILE_ATTRIBUTE_DIRECTORY},{Name:"link",Attributes:syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT,ReparseTag:0xa0000003}},nil}
		if strings.HasSuffix(p,"\\empty"){return nil,nil}
		t.Fatalf("unexpected directory %s",p)
		return nil,nil
	})
	if err!=nil{t.Fatal(err)}
	b:=ADRecoveryBoundaryObservation{Candidate:ADRecoveryScopeCandidate{
		DeclaredSets:[]ADDeclaredFileSet{{Set:ad.VSSFileSet{Path:"data",Filespec:"*",Recursive:true}}},
		RootObservations:[]ADWriterPathObservation{{DeclaredPath:"data",ResolvedPath:candidateVolume+"Data",State:"root_volume_observed"}},
		SnapshotExclusionState:"observed_writers_enumerated_matching_unverified",
	}}
	out,err:=inventoryADSnapshot(b,nil,r)
	if err!=nil||len(out.Preview.Matches)!=1||len(out.Preview.Directories)!=2||len(out.Preview.Issues)!=1||
		out.Preview.Matches[0].Path!=candidateVolume+"Data\\snapshot.dit"||out.State!="snapshot_inventory_review_required"||out.CaptureState!="not_performed"{
		t.Fatalf("snapshot inventory %+v %v",out,err)
	}
	b.Candidate.SnapshotExclusionWriters=[]ADSnapshotExclusionObservation{{WriterID:"w",InstanceID:"i",FileSets:[]ad.VSSFileSet{{Path:"data",Filespec:"skip"}}}}
	if _,err:=inventoryADSnapshot(b,nil,r);err==nil{t.Fatal("missing exclusion accepted")}
}
