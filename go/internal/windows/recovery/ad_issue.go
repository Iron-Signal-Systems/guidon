// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// ADLabJobRequest contains only explicitly reviewed scope and destination
// fields. The issuer cannot independently establish that the scope is safe.
type ADLabJobRequest struct {
	Host,DomainGUID,DomainSID,WorkerSID,Drive,VolumeGUID,DiskID string
	ProfileSHA256,ScopeSHA256 string
	MinimumAvailableBytes uint64
	Lifetime time.Duration
	FullWriterCandidate bool
}

type ADLabArtifacts struct{
	Payload,Signature,PublicKey []byte
	KeyPin,OperationID string
}

func issueADLabArtifact(payload []byte,purpose,issued,operation string,now time.Time)(ADLabArtifacts,error){
	var out ADLabArtifacts
	id,err:=uuid7(now)
	if err!=nil{return out,err}
	pub,priv,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{return out,err}
	defer clear(priv)
	s:=policySignature{Schema:"guidon.signature",SchemaVersion:1,SignatureID:id,Purpose:purpose,
		Algorithm:"ed25519",SigningKeyID:digest(pub),PayloadSHA256:digest(payload),CreatedAt:issued}
	s.Signature=hex.EncodeToString(ed25519.Sign(priv,s.statement()))
	sig,err:=json.Marshal(s)
	if err!=nil{return out,err}
	if err:=verifyADCaptureSignature(payload,sig,pub,s.SigningKeyID,purpose,issued,now);err!=nil{return out,err}
	return ADLabArtifacts{payload,sig,pub,s.SigningKeyID,operation},nil
}

// IssueADLabJob generates an ephemeral job authority and a random
// replay nonce. It does not issue approval or grant capture permission.
func IssueADLabJob(r ADLabJobRequest,now time.Time)(ADLabArtifacts,error){
	var out ADLabArtifacts
	now=now.UTC()
	if r.Lifetime<=0||r.Lifetime>24*time.Hour{return out,fmt.Errorf("invalid job lifetime")}
	job,err:=uuid7(now)
	if err!=nil{return out,err}
	op,err:=uuid7(now)
	if err!=nil{return out,err}
	var nonce [32]byte
	if _,err:=rand.Read(nonce[:]);err!=nil{return out,err}
	p:=ADCaptureJob{Schema:"guidon.local_ad_capture_job",SchemaVersion:1,JobID:job,OperationID:op,
		Nonce:hex.EncodeToString(nonce[:]),Operation:adCaptureOperation,Profile:adCaptureProfile,
		ProfileSHA256:r.ProfileSHA256,ScopeSHA256:r.ScopeSHA256,Host:r.Host,DomainGUID:r.DomainGUID,
		DomainSID:r.DomainSID,WorkerSID:r.WorkerSID,DestinationDrive:r.Drive,DestinationVolumeGUID:r.VolumeGUID,
		DestinationDiskID:r.DiskID,MinimumAvailableBytes:r.MinimumAvailableBytes,
		IssuedAt:now.Format(time.RFC3339Nano),ExpiresAt:now.Add(r.Lifetime).Format(time.RFC3339Nano)}
	if r.FullWriterCandidate{p.Operation=adFullCandidateOperation;p.Profile=adFullCandidateProfile}
	b,err:=json.Marshal(p)
	if err!=nil{return out,err}
	if _,err:=decodeADCaptureJob(b,now);err!=nil{return out,err}
	return issueADLabArtifact(b,adCaptureJobPurpose,p.IssuedAt,op,now)
}

// IssueADLabApproval is a separate explicit decision over exact job
// bytes and an independently supplied job pin and digest. Generates a
// distinct ephemeral approval authority. No MFA assertion is fabricated.
func IssueADLabApproval(job,sig []byte,pub ed25519.PublicKey,pin,expectedJob,operation string,lifetime time.Duration,now time.Time)(ADLabArtifacts,error){
	var out ADLabArtifacts
	now=now.UTC()
	if !validDigest(expectedJob)||digest(job)!=expectedJob||lifetime<=0||lifetime>15*time.Minute{return out,fmt.Errorf("reviewed exact job and valid approval lifetime required")}
	p,err:=decodeADCaptureJob(job,now)
	if err!=nil{return out,err}
	if p.OperationID!=operation{return out,fmt.Errorf("reviewed operation differs from job")}
	if err:=verifyADCaptureSignature(job,sig,pub,pin,adCaptureJobPurpose,p.IssuedAt,now);err!=nil{return out,err}
	end,err:=utc(p.ExpiresAt)
	if err!=nil{return out,err}
	if now.Add(lifetime).After(end){return out,fmt.Errorf("approval would outlive job")}
	id,err:=uuid7(now)
	if err!=nil{return out,err}
	a:=ADCaptureApproval{Schema:"guidon.local_ad_capture_approval",SchemaVersion:1,ApprovalID:id,
		JobID:p.JobID,JobSHA256:expectedJob,Operation:p.Operation,Result:"authorized",
		IssuedAt:now.Format(time.RFC3339Nano),ExpiresAt:now.Add(lifetime).Format(time.RFC3339Nano)}
	b,err:=json.Marshal(a)
	if err!=nil{return out,err}
	out,err=issueADLabArtifact(b,adCaptureApprovalPurpose,a.IssuedAt,operation,now)
	if err!=nil{return out,err}
	if _,err:=VerifyADCaptureArtifacts(job,sig,b,out.Signature,ADCaptureTrust{JobKey:pub,JobPin:pin,ApprovalKey:out.PublicKey,ApprovalPin:out.KeyPin},now);err!=nil{return ADLabArtifacts{},err}
	return out,nil
}
