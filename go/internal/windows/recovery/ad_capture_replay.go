// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// adReplayRecord contains only identifiers and digests, never plaintext jobs,
// approvals, credentials, or nonce values. The nonce digest is its replay key.
type adReplayRecord struct {
	Schema string `json:"schema"`
	JobID string `json:"job_id"`
	OperationID string `json:"operation_id"`
	ApprovalID string `json:"approval_id"`
	NonceSHA256 string `json:"nonce_sha256"`
	JobSHA256 string `json:"job_sha256"`
	ApprovalSHA256 string `json:"approval_sha256"`
	ScopeSHA256 string `json:"scope_sha256"`
	ProfileSHA256 string `json:"profile_sha256"`
	DestinationDiskID string `json:"destination_disk_id"`
	DestinationVolumeGUID string `json:"destination_volume_guid"`
	WorkerSID string `json:"worker_sid"`
	ClaimedUTC string `json:"claimed_utc"`
}

type adReplayKey struct { Parent, Name string }

const (
	adReplaySchemaV1 = "guidon.ad_capture_replay_record.v1"
	adReplaySchemaV2 = "guidon.ad_capture_replay_record.v2"
)

// V1 used the disk ID as a permanent destination key. Preserve those
// exact keys and canonical bytes when reading historical records.
// V2 reserves a destination per operation, allowing history to accumulate
// without overwriting the prior disk claim. A separate reconciliation
// gate must authorize reuse; merely changing the key never permits it.
func (r adReplayRecord) destinationKey() string {
	if r.Schema==adReplaySchemaV2{return r.DestinationDiskID+"-"+r.OperationID}
	return r.DestinationDiskID
}

func (r adReplayRecord) keys() []adReplayKey {
	// Consume the operation first. A collision anywhere leaves any prefix
	// permanently held; no rollback, deletion, or automatic retry.
	return []adReplayKey{
		{"Operations",r.OperationID},
		{"Jobs",r.JobID},
		{"Approvals",r.ApprovalID},
		{"Nonces",strings.TrimPrefix(r.NonceSHA256,"sha256:")},
		{"Destinations",r.destinationKey()},
	}
}

func newADReplayRecord(e ADCaptureSignatureEvidence,now time.Time)(adReplayRecord,error){
	p,a:=e.Job,e.Approval
	if e.SignatureState!="distinct_signatures_verified_supplied_pins" ||
		e.AuthorizationState!="not_established" || e.ReplayState!="not_checked" ||
		e.CaptureState!="not_performed" || a.JobID!=p.JobID || a.JobSHA256!=e.JobSHA256 ||
		!validADCaptureMode(p.Operation,p.Profile) || a.Operation!=p.Operation || a.Result!="authorized" ||
		!lowerHex(p.Nonce,64) || p.Nonce==strings.Repeat("0",64){
		return adReplayRecord{},fmt.Errorf("invalid AD signature evidence for proposed replay record")
	}
	if _,_,err:=adCaptureLifetime(p.IssuedAt,p.ExpiresAt,now,24*time.Hour);err!=nil{return adReplayRecord{},err}
	if _,_,err:=adCaptureLifetime(a.IssuedAt,a.ExpiresAt,now,15*time.Minute);err!=nil{return adReplayRecord{},err}
	r:=adReplayRecord{
		Schema:adReplaySchemaV1,JobID:p.JobID,OperationID:p.OperationID,ApprovalID:a.ApprovalID,
		NonceSHA256:digest([]byte(p.Nonce)),JobSHA256:e.JobSHA256,ApprovalSHA256:e.ApprovalSHA256,
		ScopeSHA256:p.ScopeSHA256,ProfileSHA256:p.ProfileSHA256,DestinationDiskID:p.DestinationDiskID,
		DestinationVolumeGUID:p.DestinationVolumeGUID,WorkerSID:p.WorkerSID,ClaimedUTC:now.UTC().Format(time.RFC3339Nano),
	}
	return r,r.validate()
}

func (r adReplayRecord) validate()error{
	if (r.Schema!=adReplaySchemaV1&&r.Schema!=adReplaySchemaV2) || !nonzeroUUID(r.JobID,true) ||
		!nonzeroUUID(r.OperationID,true)||!nonzeroUUID(r.ApprovalID,true)||
		r.JobID==r.OperationID||r.JobID==r.ApprovalID||r.OperationID==r.ApprovalID||
		!nonzeroUUID(r.DestinationDiskID,false){
		return fmt.Errorf("invalid AD replay record identity")
	}
	for _,v:=range []string{r.NonceSHA256,r.JobSHA256,r.ApprovalSHA256,r.ScopeSHA256,r.ProfileSHA256}{
		if !validDigest(v){return fmt.Errorf("invalid AD replay record digest")}
	}
	g:=r.DestinationVolumeGUID
	if len(g)!=49||!strings.HasPrefix(g,`\\?\Volume{`)||!strings.HasSuffix(g,`}\`)||!nonzeroUUID(g[11:47],false){
		return fmt.Errorf("invalid AD replay destination volume")
	}
	pos:=strings.LastIndex(r.WorkerSID,"-")
	if pos<0||!adWorkerSID(r.WorkerSID[:pos],r.WorkerSID){return fmt.Errorf("invalid AD replay worker SID")}
	_,err:=utc(r.ClaimedUTC)
	return err
}

func decodeADReplayRecord(raw []byte)(adReplayRecord,error){
	var r adReplayRecord
	if err:=flatJSON(raw,&r,"schema","job_id","operation_id","approval_id","nonce_sha256","job_sha256","approval_sha256","scope_sha256","profile_sha256","destination_disk_id","destination_volume_guid","worker_sid","claimed_utc");err!=nil{return r,err}
	if err:=r.validate();err!=nil{return r,err}
	b,err:=json.Marshal(r)
	if err!=nil||!bytes.Equal(b,raw){return r,fmt.Errorf("noncanonical AD replay record")}
	return r,nil
}

// writeADReplayClaims is an internal sequencing primitive, not an admission
// API. The caller must hold the verified trust, live authorization and
// cross-profile ownership boundary. No current executable calls it.
func writeADReplayClaims(r adReplayRecord,create func(adReplayKey,[]byte)error)error{
	if err:=r.validate();err!=nil{return err}
	raw,err:=json.Marshal(r)
	if err!=nil{return err}
	for _,key:=range r.keys(){
		if err:=create(key,raw);err!=nil{return fmt.Errorf("AD replay claim %s held or incomplete: %w",key.Parent,err)}
	}
	return nil
}

// reconcileADReplayClaims compares the exact canonical records across all
// five namespaces. Any orphan, unreadable record, or mismatch is a hold.
// A matched record is still consumed, not permission to resume.
func reconcileADReplayClaims(records map[adReplayKey][]byte,workerSID string)(int,error){
	operations:=0
	for k,raw:=range records{
		r,err:=decodeADReplayRecord(raw)
		if err!=nil||r.WorkerSID!=workerSID{return operations,fmt.Errorf("invalid AD replay record in %s",k.Parent)}
		own:=false
		for _,expected:=range r.keys(){
			if k==expected{own=true}
			if other,ok:=records[expected];!ok||!bytes.Equal(raw,other){
				return operations,fmt.Errorf("missing or conflicting AD replay claim in %s",expected.Parent)
			}
		}
		if !own{return operations,fmt.Errorf("unexpected AD replay key in %s",k.Parent)}
		if k.Parent=="Operations"{operations++}
	}
	return operations,nil
}
