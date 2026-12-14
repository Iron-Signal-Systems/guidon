// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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

// Old v1 and new v2 records must coexist on the same destination disk.
// Reconciliation does not erase either operation or make its IDs reusable.
func TestADClosedHistoryRetainsDestinationClaims(t *testing.T){
	old:=testADReplayRecord(t)
	next:=old
	next.Schema=adReplaySchemaV2
	next.OperationID="019b0000-0000-7000-8000-000000000011"
	next.JobID="019b0000-0000-7000-8000-000000000012"
	next.ApprovalID="019b0000-0000-7000-8000-000000000013"
	next.NonceSHA256=digest([]byte("new nonce"))
	next.JobSHA256=digest([]byte("new job"))
	next.ApprovalSHA256=digest([]byte("new approval"))
	records:=map[adReplayKey][]byte{}
	create:=func(k adReplayKey,b []byte)error{
		if _,ok:=records[k];ok{return errors.New("existing claim")}
		records[k]=append([]byte(nil),b...)
		return nil
	}
	if err:=writeADReplayClaims(old,create);err!=nil{t.Fatal(err)}
	if old.destinationKey()!=old.DestinationDiskID{t.Fatal("v1 destination key changed")}
	if next.destinationKey()!=next.DestinationDiskID+"-"+next.OperationID{t.Fatal("v2 destination key not operation scoped")}
	if err:=writeADReplayClaims(next,create);err!=nil{t.Fatal(err)}
	if count,err:=reconcileADReplayClaims(records,old.WorkerSID);err!=nil||count!=2||len(records)!=10{t.Fatalf("history %d claims %d: %v",count,len(records),err)}
	if err:=writeADReplayClaims(old,create);err==nil{t.Fatal("old operation replay accepted")}
	journals,resolutions:=map[string][]byte{},map[string][]byte{}
	now:=time.Date(2026,12,13,15,3,0,0,time.UTC)
	observed:=now.Add(-time.Minute)
	sets:=[]string{"22222222-2222-4222-8222-222222222222","44444444-4444-4444-8444-444444444444"}
	snaps:=[]string{"33333333-3333-4333-8333-333333333333","55555555-5555-4555-8555-555555555555"}
	for i,r:=range []adReplayRecord{old,next}{
		j,err:=newADSnapshotJournal(r,[]string{candidateVolume},[]ad.ADCopySnapshot{{VolumeGUID:candidateVolume,SetID:sets[i],SnapshotID:snaps[i]}},observed)
		if err!=nil{t.Fatal(err)}
		b,err:=encodeADSnapshotJournal(j,r)
		if err!=nil{t.Fatal(err)}
		journals[r.OperationID]=b
		x:=adHistoryResolution{
			Schema:"guidon.ad_capture_history_resolution.v1",OperationID:r.OperationID,
			ClaimSHA256:digest(records[adReplayKey{"Operations",r.OperationID}]),JournalSHA256:digest(b),
			ReviewedUTC:now.Format(time.RFC3339Nano),State:"failed_unpublished_candidate_preserved_snapshot_absence_reviewed",
		}
		resolutions[r.OperationID],err=json.Marshal(x)
		if err!=nil{t.Fatal(err)}
	}
	calls:=0
	absent:=func(adSnapshotJournal)error{calls++;return nil}
	if err:=validateADClosedHistory(records,journals,resolutions,old.WorkerSID,now,absent);err!=nil||calls!=2{t.Fatalf("closed history: checks=%d err=%v",calls,err)}
	if err:=validateADClosedHistory(records,journals,resolutions,old.WorkerSID,now,func(adSnapshotJournal)error{return errors.New("snapshot still present")});err==nil{t.Fatal("live snapshot accepted")}
	if err:=validateADClosedHistory(records,journals,resolutions,old.WorkerSID,now,nil);err==nil{t.Fatal("missing native observation accepted")}
	saved:=resolutions[old.OperationID]
	delete(resolutions,old.OperationID)
	if err:=validateADClosedHistory(records,journals,resolutions,old.WorkerSID,now,absent);err==nil{t.Fatal("unresolved operation accepted")}
	resolutions[old.OperationID]=resolutions[next.OperationID]
	if err:=validateADClosedHistory(records,journals,resolutions,old.WorkerSID,now,absent);err==nil{t.Fatal("foreign resolution accepted")}
	resolutions[old.OperationID]=saved
	if err:=validateADClosedHistory(records,journals,resolutions,old.WorkerSID,now.Add(-time.Second),absent);err==nil{t.Fatal("future reconciliation accepted")}
	delete(journals,old.OperationID)
	if err:=validateADClosedHistory(records,journals,resolutions,old.WorkerSID,now,absent);err==nil{t.Fatal("missing journal accepted")}
	if len(records)!=10{t.Fatal("history mutated")}
}

// The real destination check accepts only the exact historical failed
// package, not arbitrary content, a publication marker, a missing
// directory or a different volume. All fixtures are synthetic.
func TestADClosedHistoryDestinationAllowlist(t *testing.T){
	r:=testADReplayRecord(t)
	h:=adClosedHistory{operations:[]adReplayRecord{r}}
	root:=t.TempDir()
	p:=filepath.Join(root,"Guidon-AD-"+r.OperationID)
	check:=func()error{return h.checkDestination(root,r.DestinationDiskID,r.DestinationVolumeGUID)}
	if err:=check();err==nil{t.Fatal("missing historical package accepted")}
	if err:=os.Mkdir(p,0700);err!=nil{t.Fatal(err)}
	for _,name:=range []string{adLocalDataName,adLocalManifestName}{
		if err:=os.WriteFile(filepath.Join(p,name),nil,0600);err!=nil{t.Fatal(err)}
	}
	if err:=check();err!=nil{t.Fatalf("preserved unpublished directory: %v",err)}
	if err:=h.checkDestination(root,r.DestinationDiskID,candidateVolume);err==nil{t.Fatal("changed volume accepted")}
	extra:=filepath.Join(root,"unrelated")
	if err:=os.WriteFile(extra,nil,0600);err!=nil{t.Fatal(err)}
	if err:=check();err==nil{t.Fatal("unknown destination entry accepted")}
	if err:=os.Remove(extra);err!=nil{t.Fatal(err)}
	marker:=filepath.Join(p,adLocalCommitName)
	if err:=os.WriteFile(marker,nil,0600);err!=nil{t.Fatal(err)}
	if err:=check();err==nil{t.Fatal("published or partially published package accepted as failed")}
	if err:=os.Remove(marker);err!=nil{t.Fatal(err)}
	if err:=check();err!=nil{t.Fatal(err)}
}
