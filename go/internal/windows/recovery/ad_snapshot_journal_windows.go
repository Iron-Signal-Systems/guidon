// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"syscall"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

const adSnapshotJournalRegistry=adCaptureStateRegistry+`\SnapshotJournals`

// Record the exact native identities before PrepareForBackup. No shadow
// device paths, credentials, signed payloads or recovery data are persisted.
type adSnapshotJournalMember struct {
	VolumeGUID string `json:"volume_guid"`
	SnapshotID string `json:"snapshot_id"`
}

type adSnapshotJournal struct {
	Schema string `json:"schema"`
	OperationID string `json:"operation_id"`
	ClaimSHA256 string `json:"claim_sha256"`
	SetID string `json:"snapshot_set_id"`
	Members []adSnapshotJournalMember `json:"members"`
	ObservedUTC string `json:"observed_utc"`
	State string `json:"state"`
}

func newADSnapshotJournal(r adReplayRecord,volumes []string,ids []ad.ADCopySnapshot,now time.Time)(adSnapshotJournal,error){
	var j adSnapshotJournal
	if err:=r.validate();err!=nil{return j,err}
	if len(volumes)==0||len(volumes)>64||len(ids)!=len(volumes)||now.IsZero(){return j,fmt.Errorf("invalid snapshot journal scope")}
	claim,err:=json.Marshal(r)
	if err!=nil{return j,err}
	j=adSnapshotJournal{Schema:"guidon.ad_snapshot_journal.v1",OperationID:r.OperationID,ClaimSHA256:digest(claim),
		SetID:ids[0].SetID,ObservedUTC:now.UTC().Format(time.RFC3339Nano),State:"snapshot_ids_defined_prepare_not_observed"}
	want:=map[string]bool{}
	for _,v:=range volumes{
		g,err:=guidRoot(v)
		if err!=nil||g!=v||len(v)!=49||want[v]||v==r.DestinationVolumeGUID{return j,fmt.Errorf("invalid journal source volume")}
		want[v]=true
	}
	for _,s:=range ids{
		if !want[s.VolumeGUID]||s.SetID!=j.SetID||s.Device!=""{return j,fmt.Errorf("snapshot journal differs from reviewed source set")}
		j.Members=append(j.Members,adSnapshotJournalMember{s.VolumeGUID,s.SnapshotID})
		delete(want,s.VolumeGUID)
	}
	sort.Slice(j.Members,func(i,k int)bool{return j.Members[i].VolumeGUID<j.Members[k].VolumeGUID})
	return j,j.validate(r)
}

func (j adSnapshotJournal)validate(r adReplayRecord)error{
	if err:=r.validate();err!=nil{return err}
	claim,err:=json.Marshal(r)
	if err!=nil{return err}
	if j.Schema!="guidon.ad_snapshot_journal.v1"||j.OperationID!=r.OperationID||j.ClaimSHA256!=digest(claim)||
		!nonzeroUUID(j.SetID,false)||len(j.Members)==0||len(j.Members)>64||
		j.State!="snapshot_ids_defined_prepare_not_observed"{return fmt.Errorf("invalid snapshot journal binding")}
	observed,err:=utc(j.ObservedUTC)
	if err!=nil{return err}
	claimed,err:=utc(r.ClaimedUTC)
	if err!=nil||observed.Before(claimed){return fmt.Errorf("snapshot journal predates claim")}
	seen:=map[string]bool{}
	for i,m:=range j.Members{
		g,err:=guidRoot(m.VolumeGUID)
		if err!=nil||g!=m.VolumeGUID||len(g)!=49||m.VolumeGUID==r.DestinationVolumeGUID||
			!nonzeroUUID(m.SnapshotID,false)||m.SnapshotID==j.SetID||seen[m.SnapshotID]||
			(i>0&&j.Members[i-1].VolumeGUID>=m.VolumeGUID){
			return fmt.Errorf("invalid or duplicate journal member")
		}
		seen[m.SnapshotID]=true
	}
	return nil
}

func encodeADSnapshotJournal(j adSnapshotJournal,r adReplayRecord)([]byte,error){
	if err:=j.validate(r);err!=nil{return nil,err}
	b,err:=json.Marshal(j)
	if err!=nil{return nil,err}
	if len(b)>maxPolicyBytes{return nil,fmt.Errorf("snapshot journal exceeds registry record limit")}
	return b,nil
}

func decodeADSnapshotJournal(raw []byte,r adReplayRecord)(adSnapshotJournal,error){
	var j adSnapshotJournal
	if len(raw)==0||len(raw)>maxPolicyBytes{return j,fmt.Errorf("invalid snapshot journal size")}
	if err:=json.Unmarshal(raw,&j);err!=nil{return j,err}
	b,err:=encodeADSnapshotJournal(j,r)
	if err!=nil||!bytes.Equal(b,raw){return j,fmt.Errorf("invalid or noncanonical snapshot journal: %v",err)}
	return j,nil
}

func openADSnapshotJournals(sid string,access uint32)(syscall.Handle,error){
	return openProtectedRegistry(adSnapshotJournalRegistry,stateSDDL(sid),access)
}

// The initial single-operation lab profile has no crash-reconciliation
// release authority. Any prior claim or journal requires explicit review;
// never assume a disappeared mutex proves the previous VSS session ended.
func checkADInitialJournalHistory(claimCount int,names []string)error{
	if claimCount!=0||len(names)!=0{return fmt.Errorf("prior AD capture history requires reconciliation; no automatic reuse")}
	return nil
}

func inspectADInitialJournalHistory(sid string,claimCount int)(err error){
	parent,err:=openADSnapshotJournals(sid,syscall.KEY_QUERY_VALUE|syscall.KEY_ENUMERATE_SUB_KEYS)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,syscall.RegCloseKey(parent))}()
	names,err:=stateNames(parent,maxStateKeys)
	if err!=nil{return err}
	return checkADInitialJournalHistory(claimCount,names)
}

// Verify the complete five-key claim again and bind the journal to the
// exact canonical record before creating the new nonvolatile registry key.
func persistADSnapshotJournal(r adReplayRecord,j adSnapshotJournal)(err error){
	raw,err:=encodeADSnapshotJournal(j,r)
	if err!=nil{return err}
	parents,err:=openADReplayParents(r.WorkerSID,syscall.KEY_ENUMERATE_SUB_KEYS|syscall.KEY_QUERY_VALUE)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,closeADReplayParents(parents))}()
	records,err:=readADReplayParents(parents)
	if err!=nil{return err}
	if count,err:=reconcileADReplayClaims(records,r.WorkerSID);err!=nil||count!=1{
		return fmt.Errorf("initial AD replay history not uniquely reserved: %v",err)
	}
	claim,err:=json.Marshal(r)
	if err!=nil{return err}
	for _,key:=range r.keys(){if !bytes.Equal(records[key],claim){return fmt.Errorf("snapshot journal claim mismatch")}}
	parent,err:=openADSnapshotJournals(r.WorkerSID,syscall.KEY_CREATE_SUB_KEY|syscall.KEY_QUERY_VALUE|syscall.KEY_ENUMERATE_SUB_KEYS)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,syscall.RegCloseKey(parent))}()
	names,err:=stateNames(parent,maxStateKeys)
	if err!=nil{return err}
	if len(names)!=0{return fmt.Errorf("snapshot journal already present; hold retained")}
	child,err:=createStateKey(parent,r.OperationID,raw)
	if err!=nil{return err}
	if err:=syscall.RegCloseKey(child);err!=nil{return err}
	child,err=openStateChild(parent,r.OperationID)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,syscall.RegCloseKey(child))}()
	got,err:=stateRecordBytes(child)
	if err!=nil{return err}
	if _,err:=stateNames(child,0);err!=nil{return err}
	if _,err:=decodeADSnapshotJournal(got,r);err!=nil{return err}
	if !bytes.Equal(got,raw){return fmt.Errorf("snapshot journal readback mismatch")}
	return nil
}
