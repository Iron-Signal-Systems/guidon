// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADSnapshotJournalExactClaim(t *testing.T){
	r:=testADReplayRecord(t)
	now:=time.Date(2026,12,13,15,1,0,0,time.UTC)
	v:=candidateVolume
	ids:=[]ad.ADCopySnapshot{{VolumeGUID:v,SetID:"22222222-2222-4222-8222-222222222222",SnapshotID:"33333333-3333-4333-8333-333333333333"}}
	j,err:=newADSnapshotJournal(r,[]string{v},ids,now)
	if err!=nil{t.Fatal(err)}
	b,err:=encodeADSnapshotJournal(j,r)
	if err!=nil{t.Fatal(err)}
	if _,err:=decodeADSnapshotJournal(b,r);err!=nil{t.Fatal(err)}
	changed:=r;changed.JobSHA256=digest([]byte("different"))
	if _,err:=decodeADSnapshotJournal(b,changed);err==nil{t.Fatal("journal accepted under different claim")}
	if _,err:=decodeADSnapshotJournal(append([]byte(" "),b...),r);err==nil{t.Fatal("noncanonical journal accepted")}
	ids[0].Device=`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7`
	if _,err:=newADSnapshotJournal(r,[]string{v},ids,now);err==nil{t.Fatal("post-snapshot device accepted in pre-prepare journal")}
	if err:=checkADInitialJournalHistory(0,nil);err!=nil{t.Fatal(err)}
	if err:=checkADInitialJournalHistory(1,nil);err==nil{t.Fatal("prior claim ignored")}
	if err:=checkADInitialJournalHistory(0,[]string{r.OperationID});err==nil{t.Fatal("orphan journal ignored")}
}

func TestADCaptureCriticalDiskExclusion(t *testing.T){
	c:=ADCaptureContract{
		Preview:ADFilePreview{Boundary:ADRecoveryBoundaryObservation{Candidate:ADRecoveryScopeCandidate{ObservedVolumes:[]string{candidateVolume}}}},
		Destination:&ADDestinationObservation{Target:Target{VolumeGUID:`\\?\Volume{aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa}\`,DiskNumber:5},
			ObservedSourceVolumes:[]Target{{VolumeGUID:candidateVolume,DiskNumber:1}}},
	}
	critical:=[]Target{{VolumeGUID:`\\?\Volume{bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb}\`,DiskNumber:2}}
	v,err:=adCaptureSourceVolumes(c,critical)
	if err!=nil||len(v)!=1||v[0]!=candidateVolume{t.Fatalf("source selection %v %v",v,err)}
	critical[0].DiskNumber=5
	if _,err:=adCaptureSourceVolumes(c,critical);err==nil{t.Fatal("critical disk accepted as destination")}
}
