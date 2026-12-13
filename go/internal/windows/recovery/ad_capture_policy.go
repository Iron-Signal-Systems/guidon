// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	adCaptureJobPurpose = "GUIDON:LOCAL-AD-CAPTURE-JOB:V1"
	adCaptureApprovalPurpose = "GUIDON:LOCAL-AD-CAPTURE-APPROVAL:V1"
	adCaptureOperation = "ad_directory_services_copy"
	adCaptureProfile = "local_ad_capture_v1_draft"
	adFullCandidateOperation = "ad_directory_services_full_candidate"
	adFullCandidateProfile = "local_ad_full_candidate_v1_draft"
)

// ADCaptureJob is a draft standalone request, not the remote Job v1
// envelope. It has no generic execution fields or full-system operation.
type ADCaptureJob struct {
	Schema string `json:"schema"`
	SchemaVersion int `json:"schema_version"`
	JobID string `json:"job_id"`
	OperationID string `json:"operation_id"`
	Nonce string `json:"nonce"`
	Operation string `json:"operation"`
	Profile string `json:"profile"`
	ProfileSHA256 string `json:"profile_sha256"`
	ScopeSHA256 string `json:"scope_sha256"`
	Host string `json:"host"`
	DomainGUID string `json:"domain_guid"`
	DomainSID string `json:"domain_sid"`
	WorkerSID string `json:"worker_sid"`
	DestinationDrive string `json:"destination_drive"`
	DestinationVolumeGUID string `json:"destination_volume_guid"`
	DestinationDiskID string `json:"destination_disk_id"`
	MinimumAvailableBytes uint64 `json:"minimum_available_bytes"`
	IssuedAt string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
}

// ADCaptureApproval binds a distinct authority's decision to the exact job
// bytes. It does not establish human identity or MFA on its own.
type ADCaptureApproval struct {
	Schema string `json:"schema"`
	SchemaVersion int `json:"schema_version"`
	ApprovalID string `json:"approval_id"`
	JobID string `json:"job_id"`
	JobSHA256 string `json:"job_sha256"`
	Operation string `json:"operation"`
	Result string `json:"result"`
	IssuedAt string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
}

// ADCaptureTrust contains independently provisioned pins and public keys.
// Production trust loading is deliberately not implemented by this slice.
type ADCaptureTrust struct {
	JobKey ed25519.PublicKey
	JobPin string
	ApprovalKey ed25519.PublicKey
	ApprovalPin string
}

// ADCaptureSignatureEvidence reports only the verification performed here.
// It is not an authorization token consumed by an execution path.
type ADCaptureSignatureEvidence struct {
	Job ADCaptureJob
	Approval ADCaptureApproval
	JobSHA256 string
	ApprovalSHA256 string
	SignatureState string
	AuthorizationState string
	ReplayState string
	CaptureState string
}

func nonzeroUUID(s string, v7 bool) bool {
	return uuid(s,v7) && s!="00000000-0000-0000-0000-000000000000"
}

// The initial domain profile accepts canonical domain SIDs and account
// SIDs in that domain; actual gMSA identity requires native verification.
func adDomainSID(s string) bool {
	parts:=strings.Split(s,"-")
	if len(parts)!=7 || strings.Join(parts[:4],"-")!="S-1-5-21"{return false}
	for _,p:=range parts[4:]{
		n,err:=strconv.ParseUint(p,10,32)
		if err!=nil || strconv.FormatUint(n,10)!=p{return false}
	}
	return true
}

func adWorkerSID(domain,worker string) bool {
	prefix:=domain+"-"
	if !adDomainSID(domain)||!strings.HasPrefix(worker,prefix){return false}
	s:=strings.TrimPrefix(worker,prefix)
	n,err:=strconv.ParseUint(s,10,32)
	return err==nil && n!=0 && strconv.FormatUint(n,10)==s
}

func adCaptureHost(s string) bool {
	if len(s)>253 || !strings.Contains(s,".") || s!=strings.ToLower(s){return false}
	for _,label:=range strings.Split(s,"."){
		if len(label)==0||len(label)>63||label[0]=='-'||label[len(label)-1]=='-'{return false}
		for _,r:=range label{if !(r>='a'&&r<='z'||r>='0'&&r<='9'||r=='-'){return false}}
	}
	return true
}

func adCaptureLifetime(issued,expires string,now time.Time,max time.Duration)(time.Time,time.Time,error){
	start,err:=utc(issued)
	if err!=nil{return time.Time{},time.Time{},err}
	end,err:=utc(expires)
	if err!=nil{return time.Time{},time.Time{},err}
	if !end.After(start)||end.Sub(start)>max||now.Before(start)||!now.Before(end){
		return time.Time{},time.Time{},fmt.Errorf("AD capture artifact outside permitted lifetime")
	}
	return start,end,nil
}

func validADCaptureMode(operation,profile string)bool{
	return (operation==adCaptureOperation&&profile==adCaptureProfile)||(operation==adFullCandidateOperation&&profile==adFullCandidateProfile)
}

func decodeADCaptureJob(payload []byte,now time.Time)(ADCaptureJob,error){
	var p ADCaptureJob
	if err:=flatJSON(payload,&p,"schema","schema_version","job_id","operation_id","nonce","operation","profile","profile_sha256","scope_sha256","host","domain_guid","domain_sid","worker_sid","destination_drive","destination_volume_guid","destination_disk_id","minimum_available_bytes","issued_at","expires_at");err!=nil{return p,err}
	if p.Schema!="guidon.local_ad_capture_job"||p.SchemaVersion!=1||!validADCaptureMode(p.Operation,p.Profile){
		return p,fmt.Errorf("unsupported AD capture job or profile")
	}
	if !nonzeroUUID(p.JobID,true)||!nonzeroUUID(p.OperationID,true)||p.JobID==p.OperationID||
		!lowerHex(p.Nonce,64)||p.Nonce==strings.Repeat("0",64){
		return p,fmt.Errorf("invalid job, operation or replay identity")
	}
	if !adCaptureHost(p.Host)||!nonzeroUUID(p.DomainGUID,false)||!adWorkerSID(p.DomainSID,p.WorkerSID){
		return p,fmt.Errorf("invalid local AD identity binding")
	}
	root,err:=driveRoot(p.DestinationDrive)
	if err!=nil||root[:2]!=p.DestinationDrive{return p,fmt.Errorf("invalid canonical destination drive")}
	g:=p.DestinationVolumeGUID
	if len(g)!=49||!strings.HasPrefix(g,`\\?\Volume{`)||!strings.HasSuffix(g,`}\`)||!nonzeroUUID(g[11:47],false)||
		!nonzeroUUID(p.DestinationDiskID,false)||p.MinimumAvailableBytes==0{
		return p,fmt.Errorf("invalid destination binding")
	}
	if !validDigest(p.ProfileSHA256)||!validDigest(p.ScopeSHA256){return p,fmt.Errorf("invalid profile or scope digest")}
	_,_,err=adCaptureLifetime(p.IssuedAt,p.ExpiresAt,now,24*time.Hour)
	return p,err
}

func decodeADCaptureApproval(raw,jobBytes []byte,job ADCaptureJob,now time.Time)(ADCaptureApproval,error){
	var a ADCaptureApproval
	if err:=flatJSON(raw,&a,"schema","schema_version","approval_id","job_id","job_sha256","operation","result","issued_at","expires_at");err!=nil{return a,err}
	if a.Schema!="guidon.local_ad_capture_approval"||a.SchemaVersion!=1||!nonzeroUUID(a.ApprovalID,true)||
		a.ApprovalID==job.JobID||a.ApprovalID==job.OperationID||a.JobID!=job.JobID||a.JobSHA256!=digest(jobBytes)||a.Operation!=job.Operation{
		return a,fmt.Errorf("approval does not bind the exact AD capture job")
	}
	if a.Result!="authorized"{return a,fmt.Errorf("AD capture approval result is not authorized")}
	start,end,err:=adCaptureLifetime(a.IssuedAt,a.ExpiresAt,now,15*time.Minute)
	if err!=nil{return a,err}
	js,_:=utc(job.IssuedAt)
	je,_:=utc(job.ExpiresAt)
	if start.Before(js)||end.After(je){return a,fmt.Errorf("approval lifetime exceeds job")}
	return a,nil
}

func verifyADCaptureSignature(payload,envelope []byte,key ed25519.PublicKey,pin,purpose,issued string,now time.Time)error{
	var s policySignature
	if err:=flatJSON(envelope,&s,"schema","schema_version","signature_id","purpose","algorithm","signing_key_id","payload_sha256","created_at","signature");err!=nil{return err}
	if s.Schema!="guidon.signature"||s.SchemaVersion!=1||s.Purpose!=purpose||s.Algorithm!="ed25519"||!nonzeroUUID(s.SignatureID,true){
		return fmt.Errorf("wrong AD capture signature purpose or envelope")
	}
	if len(key)!=ed25519.PublicKeySize||!validDigest(pin)||digest(key)!=pin||s.SigningKeyID!=pin||s.PayloadSHA256!=digest(payload)||!lowerHex(s.Signature,128){
		return fmt.Errorf("AD capture signature trust or exact-byte binding mismatch")
	}
	created,err:=utc(s.CreatedAt)
	if err!=nil{return err}
	start,err:=utc(issued)
	if err!=nil||created.Before(start)||created.After(now){return fmt.Errorf("AD capture signature time outside artifact lifetime")}
	signature,err:=hex.DecodeString(s.Signature)
	if err!=nil||!ed25519.Verify(key,s.statement(),signature){return fmt.Errorf("AD capture signature invalid")}
	return nil
}

// VerifyADCaptureArtifacts checks separate signatures, exact-byte bindings
// and supplied trust pins. It does not claim approved profile contents,
// authenticated human/MFA evidence, trusted pin provisioning, nonce entropy,
// replay exclusion, live scope matching or permission to execute.
func VerifyADCaptureArtifacts(jobBytes,jobSignature,approvalBytes,approvalSignature []byte,trust ADCaptureTrust,now time.Time)(ADCaptureSignatureEvidence,error){
	var out ADCaptureSignatureEvidence
	if trust.JobPin==trust.ApprovalPin || len(trust.JobKey)!=ed25519.PublicKeySize||len(trust.ApprovalKey)!=ed25519.PublicKeySize||
		trust.JobKey.Equal(trust.ApprovalKey){
		return out,fmt.Errorf("distinct AD job and approval keys required")
	}
	job,err:=decodeADCaptureJob(jobBytes,now)
	if err!=nil{return out,err}
	if err:=verifyADCaptureSignature(jobBytes,jobSignature,trust.JobKey,trust.JobPin,adCaptureJobPurpose,job.IssuedAt,now);err!=nil{return out,err}
	approval,err:=decodeADCaptureApproval(approvalBytes,jobBytes,job,now)
	if err!=nil{return out,err}
	if err:=verifyADCaptureSignature(approvalBytes,approvalSignature,trust.ApprovalKey,trust.ApprovalPin,adCaptureApprovalPurpose,approval.IssuedAt,now);err!=nil{return out,err}
	return ADCaptureSignatureEvidence{
		Job:job,Approval:approval,JobSHA256:digest(jobBytes),ApprovalSHA256:digest(approvalBytes),
		SignatureState:"distinct_signatures_verified_supplied_pins",
		AuthorizationState:"not_established",ReplayState:"not_checked",CaptureState:"not_performed",
	},nil
}
