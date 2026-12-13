// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"time"
)
func TestADLabIssueDistinctAuthorities(t *testing.T){
	now:=time.Date(2026,12,13,19,0,0,0,time.UTC)
	r:=ADLabJobRequest{Host:"dc.example.test",DomainGUID:"11111111-1111-4111-8111-111111111111",DomainSID:"S-1-5-21-1-2-3",WorkerSID:"S-1-5-21-1-2-3-1001",
		Drive:"J:",VolumeGUID:`\\?\Volume{22222222-2222-4222-8222-222222222222}\`,DiskID:"33333333-3333-4333-8333-333333333333",
		ProfileSHA256:digest([]byte("profile")),ScopeSHA256:digest([]byte("scope")),MinimumAvailableBytes:1<<30,Lifetime:time.Hour}
	j,err:=IssueADLabJob(r,now)
	if err!=nil{t.Fatal(err)}
	a,err:=IssueADLabApproval(j.Payload,j.Signature,j.PublicKey,j.KeyPin,digest(j.Payload),j.OperationID,10*time.Minute,now)
	if err!=nil||a.KeyPin==j.KeyPin{t.Fatalf("approval %v",err)}
	if _,err:=IssueADLabApproval(j.Payload,j.Signature,j.PublicKey,j.KeyPin,digest([]byte("wrong")),j.OperationID,10*time.Minute,now);err==nil{t.Fatal("incorrect job digest approved")}
	if _,err:=IssueADLabApproval(j.Payload,j.Signature,j.PublicKey,j.KeyPin,digest(j.Payload),j.OperationID,16*time.Minute,now);err==nil{t.Fatal("excessive approval lifetime")}
}

func TestADFullWriterCandidateExplicitAuthorization(t *testing.T){
	now:=time.Date(2026,12,13,19,0,0,0,time.UTC)
	r:=ADLabJobRequest{Host:"dc.example.test",DomainGUID:"11111111-1111-4111-8111-111111111111",DomainSID:"S-1-5-21-1-2-3",WorkerSID:"S-1-5-21-1-2-3-1001",
		Drive:"J:",VolumeGUID:`\\?\Volume{22222222-2222-4222-8222-222222222222}\`,DiskID:"33333333-3333-4333-8333-333333333333",
		ProfileSHA256:digest([]byte("full candidate profile")),ScopeSHA256:digest([]byte("scope")),MinimumAvailableBytes:1<<30,Lifetime:time.Hour,FullWriterCandidate:true}
	j,err:=IssueADLabJob(r,now)
	if err!=nil{t.Fatal(err)}
	a,err:=IssueADLabApproval(j.Payload,j.Signature,j.PublicKey,j.KeyPin,digest(j.Payload),j.OperationID,10*time.Minute,now)
	if err!=nil{t.Fatal(err)}
	e,err:=VerifyADCaptureArtifacts(j.Payload,j.Signature,a.Payload,a.Signature,ADCaptureTrust{JobKey:j.PublicKey,JobPin:j.KeyPin,ApprovalKey:a.PublicKey,ApprovalPin:a.KeyPin},now)
	if err!=nil||e.Job.Operation!=adFullCandidateOperation||e.Job.Profile!=adFullCandidateProfile{t.Fatalf("full candidate binding %v",err)}
	if _,err:=newADReplayRecord(e,now);err!=nil{t.Fatal(err)}
	if validADCaptureMode(adFullCandidateOperation,adCaptureProfile)||validADCaptureMode(adCaptureOperation,adFullCandidateProfile){t.Fatal("cross-mode authorization accepted")}
}
