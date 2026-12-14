// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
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
	return persistADSnapshotJournalWithHistory(r,j,adClosedHistory{})
}

func persistADSnapshotJournalWithHistory(r adReplayRecord,j adSnapshotJournal,history adClosedHistory)(err error){
	raw,err:=encodeADSnapshotJournal(j,r)
	if err!=nil{return err}
	parents,err:=openADReplayParents(r.WorkerSID,syscall.KEY_ENUMERATE_SUB_KEYS|syscall.KEY_QUERY_VALUE)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,closeADReplayParents(parents))}()
	records,err:=readADReplayParents(parents)
	if err!=nil{return err}
	if count,err:=reconcileADReplayClaims(records,r.WorkerSID);err!=nil||count!=len(history.operations)+1{
		return fmt.Errorf("AD replay history differs from reviewed history plus current reservation: %v",err)
	}
	if len(records)!=len(history.records)+5{return fmt.Errorf("AD replay claim count changed")}
	for key,expected:=range history.records{
		if !bytes.Equal(records[key],expected){return fmt.Errorf("historical replay claim changed")}
	}
	claim,err:=json.Marshal(r)
	if err!=nil{return err}
	for _,key:=range r.keys(){if !bytes.Equal(records[key],claim){return fmt.Errorf("snapshot journal claim mismatch")}}
	parent,err:=openADSnapshotJournals(r.WorkerSID,syscall.KEY_CREATE_SUB_KEY|syscall.KEY_QUERY_VALUE|syscall.KEY_ENUMERATE_SUB_KEYS)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,syscall.RegCloseKey(parent))}()
	names,err:=stateNames(parent,maxStateKeys)
	if err!=nil{return err}
	if len(names)!=len(history.operations){return fmt.Errorf("snapshot journal history changed")}
	want:=map[string]bool{}
	for _,r:=range history.operations{want[r.OperationID]=true}
	for _,name:=range names{
		if !want[name]{return fmt.Errorf("unexpected historical snapshot journal")}
	}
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

// adHistoryResolution is the deliberately narrow first terminal record.
// It records administrative reconciliation of a failed unpublished
// candidate, not a completed backup. The protected store and native
// cleanup observation must be checked by the caller before accepting it.
// Hashes bind the exact immutable claim and snapshot journal bytes.
type adHistoryResolution struct {
	Schema string `json:"schema"`
	OperationID string `json:"operation_id"`
	ClaimSHA256 string `json:"claim_sha256"`
	JournalSHA256 string `json:"journal_sha256"`
	ReviewedUTC string `json:"reviewed_utc"`
	State string `json:"state"`
}

func decodeADHistoryResolution(raw,claim,journal []byte,r adReplayRecord,j adSnapshotJournal,now time.Time)(adHistoryResolution,error){
	var x adHistoryResolution
	if len(raw)==0||len(raw)>maxPolicyBytes{return x,fmt.Errorf("invalid AD history resolution size")}
	if err:=json.Unmarshal(raw,&x);err!=nil{return x,err}
	canonical,err:=json.Marshal(x)
	if err!=nil||!bytes.Equal(canonical,raw){return x,fmt.Errorf("noncanonical AD history resolution")}
	if x.Schema!="guidon.ad_capture_history_resolution.v1"||x.OperationID!=r.OperationID||
		x.ClaimSHA256!=digest(claim)||x.JournalSHA256!=digest(journal)||
		x.State!="failed_unpublished_candidate_preserved_snapshot_absence_reviewed"{
		return x,fmt.Errorf("AD history resolution binding mismatch")
	}
	reviewed,err:=utc(x.ReviewedUTC)
	observed,oe:=utc(j.ObservedUTC)
	if err!=nil||oe!=nil||reviewed.Before(observed)||reviewed.After(now){
		return x,fmt.Errorf("AD history resolution time invalid")
	}
	return x,nil
}

// Validate a complete immutable ledger before admitting another operation.
// A missing claim, journal, terminal record, duplicate snapshot ID/set or
// still-observed snapshot is a hold. No record is deleted. This pure
// boundary intentionally does not query VSS or trust arbitrary caller data.
// The native adapter must obtain admin-controlled resolutions and fresh
// snapshot observations under the shared capture ownership lock.
func validateADClosedHistory(records map[adReplayKey][]byte,journals,resolutions map[string][]byte,sid string,now time.Time,snapshotAbsent func(adSnapshotJournal)error)error{
	count,err:=reconcileADReplayClaims(records,sid)
	if err!=nil{return err}
	if len(journals)!=count||len(resolutions)!=count{return fmt.Errorf("incomplete or orphan AD operation history")}
	if count>0&&(snapshotAbsent==nil||now.IsZero()){return fmt.Errorf("fresh AD history observation required")}
	seen:=map[string]bool{}
	for key,claim:=range records{
		if key.Parent!="Operations"{continue}
		r,err:=decodeADReplayRecord(claim)
		if err!=nil{return err}
		jraw,ok:=journals[r.OperationID]
		if !ok{return fmt.Errorf("AD operation journal missing")}
		j,err:=decodeADSnapshotJournal(jraw,r)
		if err!=nil{return err}
		ids:=[]string{j.SetID}
		for _,m:=range j.Members{ids=append(ids,m.SnapshotID)}
		for _,id:=range ids{
			id=strings.ToLower(id)
			if seen[id]{return fmt.Errorf("duplicate AD history snapshot identity")}
			seen[id]=true
		}
		if _,err:=decodeADHistoryResolution(resolutions[r.OperationID],claim,jraw,r,j,now);err!=nil{return err}
		if err:=snapshotAbsent(j);err!=nil{return fmt.Errorf("AD historical snapshot absence not established: %w",err)}
	}
	return nil
}

// Reconciliation records have their own administrator-owned read-only
// namespace. The worker may neither create nor edit terminal decisions.
// Each child uses the same protected owner/DACL as the parent.
const adHistoryResolutionRegistry=adCaptureStateRegistry+`\Resolutions`

func readADJournalHistory(sid string)(map[string][]byte,error){
	parent,err:=openADSnapshotJournals(sid,syscall.KEY_QUERY_VALUE|syscall.KEY_ENUMERATE_SUB_KEYS)
	if err!=nil{return nil,err}
	defer syscall.RegCloseKey(parent)
	names,err:=stateNames(parent,maxStateKeys)
	if err!=nil{return nil,err}
	out:=map[string][]byte{}
	for _,name:=range names{
		if !nonzeroUUID(name,true){return nil,fmt.Errorf("invalid AD journal key")}
		child,err:=openStateChild(parent,name)
		if err!=nil{return nil,err}
		raw,re:=stateRecordBytes(child)
		_,ne:=stateNames(child,0)
		if err:=errors.Join(re,ne,syscall.RegCloseKey(child));err!=nil{return nil,err}
		out[name]=raw
	}
	return out,nil
}

func readADHistoryResolutions(sid string)(map[string][]byte,error){
	out:=map[string][]byte{}
	parent,err:=openProtectedRegistry(adHistoryResolutionRegistry,trustSDDL(sid),syscall.KEY_QUERY_VALUE|syscall.KEY_ENUMERATE_SUB_KEYS)
	// Existing installations predate this optional namespace. Absence
	// represents zero resolutions, NEVER a closed historical operation.
	if errors.Is(err,syscall.ERROR_FILE_NOT_FOUND)||errors.Is(err,syscall.ERROR_PATH_NOT_FOUND){return out,nil}
	if err!=nil{return nil,err}
	defer syscall.RegCloseKey(parent)
	names,err:=stateNames(parent,maxStateKeys)
	if err!=nil{return nil,err}
	for _,name:=range names{
		if !nonzeroUUID(name,true){return nil,fmt.Errorf("invalid AD resolution key")}
		child,err:=openProtectedRegistry(adHistoryResolutionRegistry+`\`+name,trustSDDL(sid),syscall.KEY_QUERY_VALUE|syscall.KEY_ENUMERATE_SUB_KEYS)
		if err!=nil{return nil,err}
		raw,re:=stateRecordBytes(child)
		_,ne:=stateNames(child,0)
		if err:=errors.Join(re,ne,syscall.RegCloseKey(child));err!=nil{return nil,err}
		out[name]=raw
	}
	return out,nil
}

// Verified operation history is held in memory for the lifetime of the
// shared mutex. Only this native adapter can derive the destination list.
// The new operation is deliberately absent from the list.
type adClosedHistory struct{
	records map[adReplayKey][]byte
	operations []adReplayRecord
}

func inspectADClosedHistory(sid string)(out adClosedHistory,err error){
	parents,err:=openADReplayParents(sid,syscall.KEY_ENUMERATE_SUB_KEYS|syscall.KEY_QUERY_VALUE)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,closeADReplayParents(parents))}()
	records,err:=readADReplayParents(parents)
	if err!=nil{return out,err}
	journals,err:=readADJournalHistory(sid)
	if err!=nil{return out,err}
	resolutions,err:=readADHistoryResolutions(sid)
	if err!=nil{return out,err}
	if err:=validateADClosedHistory(records,journals,resolutions,sid,time.Now().UTC(),func(j adSnapshotJournal)error{
		ids:=make([]ad.ADCopySnapshot,0,len(j.Members))
		for _,m:=range j.Members{ids=append(ids,ad.ADCopySnapshot{VolumeGUID:m.VolumeGUID,SetID:j.SetID,SnapshotID:m.SnapshotID})}
		return ad.VerifyADHistoricalSnapshotAbsence(ids)
	});err!=nil{return out,err}
	out.records=records
	for key,raw:=range records{
		if key.Parent!="Operations"{continue}
		r,err:=decodeADReplayRecord(raw)
		if err!=nil{return adClosedHistory{},err}
		out.operations=append(out.operations,r)
	}
	return out,nil
}

// Only the exact preserved, unpublished package directories associated
// with reconciled operations on this disk AND volume are allowed. Never
// follow a reparse point or overwrite an earlier operation. A complete
// or partially published candidate requires a different terminal review.
func (h adClosedHistory)checkDestination(root,disk,volume string)error{
	want:=map[string]bool{}
	for _,r:=range h.operations{
		if r.DestinationDiskID==disk&&r.DestinationVolumeGUID!=volume{return fmt.Errorf("historical destination volume identity changed")}
		if r.DestinationVolumeGUID==volume&&r.DestinationDiskID!=disk{return fmt.Errorf("historical destination disk identity changed")}
		if r.DestinationDiskID==disk{want["Guidon-AD-"+r.OperationID]=true}
	}
	if len(want)==0{return requireFresh(root)}
	entries,err:=os.ReadDir(root)
	if err!=nil{return err}
	for _,e:=range entries{
		if (strings.EqualFold(e.Name(),"System Volume Information")||strings.EqualFold(e.Name(),"$RECYCLE.BIN"))&&e.IsDir()&&e.Type()&os.ModeSymlink==0{continue}
		if !want[e.Name()]||!e.IsDir()||e.Type()&os.ModeSymlink!=0{return fmt.Errorf("unrecognized AD destination entry")}
		path:=adJoinNative(root,e.Name())
		if err:=inspectADUnpublishedHistoryDirectory(path);err!=nil{return err}
		delete(want,e.Name())
	}
	if len(want)!=0{return fmt.Errorf("preserved failed AD candidate directory missing")}
	return nil
}

func inspectADUnpublishedHistoryDirectory(path string)(err error){
	h,err:=openADLocalDirectory(path)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,syscall.CloseHandle(h))}()
	if err:=checkADLocalNames(path,adLocalDataName,adLocalManifestName);err!=nil{return err}
	for _,name:=range []string{adLocalDataName,adLocalManifestName}{
		p,err:=syscall.UTF16PtrFromString(adJoinNative(path,name))
		if err!=nil{return err}
		f,err:=syscall.CreateFile(p,0x80,syscall.FILE_SHARE_READ,nil,syscall.OPEN_EXISTING,0x00200000,0)
		if err!=nil{return err}
		var info syscall.ByHandleFileInformation
		ie:=syscall.GetFileInformationByHandle(f,&info)
		ve:=adLocalSameVolume(h,f)
		ce:=syscall.CloseHandle(f)
		if err:=errors.Join(ie,ve,ce);err!=nil{return err}
		if info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT)!=0||info.NumberOfLinks!=1{return fmt.Errorf("invalid historical package member")}
	}
	return nil
}
