// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func testADReplayRecord(t *testing.T)adReplayRecord{
	t.Helper()
	now:=time.Date(2026,12,13,15,0,0,0,time.UTC)
	p:=ADCaptureJob{JobID:"019b0000-0000-7000-8000-000000000001",OperationID:"019b0000-0000-7000-8000-000000000002",
		Nonce:strings.Repeat("ab",32),Operation:adCaptureOperation,Profile:adCaptureProfile,ScopeSHA256:digest([]byte("scope")),ProfileSHA256:digest([]byte("profile")),
		DestinationDiskID:"11111111-1111-4111-8111-111111111111",DestinationVolumeGUID:`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`,
		WorkerSID:"S-1-5-21-1-2-3-1001",IssuedAt:"2026-12-13T14:00:00Z",ExpiresAt:"2026-12-13T16:00:00Z"}
	j:=digest([]byte("job"))
	a:=ADCaptureApproval{ApprovalID:"019b0000-0000-7000-8000-000000000003",JobID:p.JobID,JobSHA256:j,Operation:p.Operation,Result:"authorized",IssuedAt:"2026-12-13T14:55:00Z",ExpiresAt:"2026-12-13T15:05:00Z"}
	r,err:=newADReplayRecord(ADCaptureSignatureEvidence{Job:p,Approval:a,JobSHA256:j,ApprovalSHA256:digest([]byte("approval")),
		SignatureState:"distinct_signatures_verified_supplied_pins",AuthorizationState:"not_established",ReplayState:"not_checked",CaptureState:"not_performed"},now)
	if err!=nil{t.Fatal(err)}
	return r
}

func TestADReplayPermanentClaims(t *testing.T){
	r:=testADReplayRecord(t)
	for failAt:=0;failAt<=5;failAt++{
		records:=map[adReplayKey][]byte{}
		create:=func(k adReplayKey,raw []byte)error{
			if _,ok:=records[k];ok{return errors.New("exists")}
			if len(records)==failAt{return errors.New("injected failure")}
			records[k]=append([]byte(nil),raw...)
			return nil
		}
		err:=writeADReplayClaims(r,create)
		if (err!=nil)!=(failAt<5)||len(records)!=failAt{t.Fatalf("failure %d: claims %d err %v",failAt,len(records),err)}
		n,re:=reconcileADReplayClaims(records,r.WorkerSID)
		if failAt==5{
			if re!=nil||n!=1{t.Fatalf("complete claim reconciliation %d %v",n,re)}
			if err:=writeADReplayClaims(r,create);err==nil{t.Fatal("replayed operation")}
			other:=r
			other.OperationID="019b0000-0000-7000-8000-000000000004"
			if err:=writeADReplayClaims(other,create);err==nil{t.Fatal("replayed job")}
		}else if failAt>0&&re==nil{t.Fatal("partial prefix not held")}
	}
}

func TestADReplayCrossBinding(t *testing.T){
	r:=testADReplayRecord(t)
	records:=map[adReplayKey][]byte{}
	if err:=writeADReplayClaims(r,func(k adReplayKey,b []byte)error{records[k]=b;return nil});err!=nil{t.Fatal(err)}
	other:=r
	other.JobSHA256=digest([]byte("changed"))
	otherRecords:=map[adReplayKey][]byte{}
	if err:=writeADReplayClaims(other,func(k adReplayKey,b []byte)error{otherRecords[k]=b;return nil});err!=nil{t.Fatal(err)}
	key:=adReplayKey{"Destinations",r.DestinationDiskID}
	records[key]=otherRecords[key]
	if _,err:=reconcileADReplayClaims(records,r.WorkerSID);err==nil{t.Fatal("accepted mismatched destination record")}
}
