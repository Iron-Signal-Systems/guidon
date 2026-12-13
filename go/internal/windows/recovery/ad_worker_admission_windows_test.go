// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import "testing"

func TestADWorkerAdmissionReplayRefusal(t *testing.T){
	r:=testADReplayRecord(t)
	records:=map[adReplayKey][]byte{}
	if n,err:=checkADReplayUnused(r,records);err!=nil||n!=0{t.Fatalf("empty state: %d %v",n,err)}
	if err:=writeADReplayClaims(r,func(k adReplayKey,b []byte)error{records[k]=b;return nil});err!=nil{t.Fatal(err)}
	if _,err:=checkADReplayUnused(r,records);err==nil{t.Fatal("claimed request accepted")}
	other:=r
	other.OperationID="019b0000-0000-7000-8000-000000000004"
	other.JobID="019b0000-0000-7000-8000-000000000005"
	other.ApprovalID="019b0000-0000-7000-8000-000000000006"
	other.NonceSHA256=digest([]byte("new nonce"))
	if _,err:=checkADReplayUnused(other,records);err==nil{t.Fatal("claimed disk accepted")}
	other.DestinationDiskID="22222222-2222-4222-8222-222222222222"
	if n,err:=checkADReplayUnused(other,records);err!=nil||n!=1{t.Fatalf("unused identities: %d %v",n,err)}
	delete(records,adReplayKey{"Jobs",r.JobID})
	if _,err:=checkADReplayUnused(other,records);err==nil{t.Fatal("inconsistent state accepted")}
}

func TestADWorkerAdmissionOwnershipRefusal(t *testing.T){
	l:=StateObservation{TargetState:"no_local_claim_observed"}
	n:=BackupOwnershipObservation{State:"no_active_job_or_policy_observed"}
	if err:=validateADOwnershipObservation(l,n);err!=nil{t.Fatal(err)}
	l.InconsistentCount=1
	if err:=validateADOwnershipObservation(l,n);err==nil{t.Fatal("inconsistent legacy state accepted")}
	l.InconsistentCount=0
	l.TargetState="held_state_inconsistent"
	if err:=validateADOwnershipObservation(l,n);err==nil{t.Fatal("legacy destination conflict accepted")}
	l.TargetState="no_local_claim_observed"
	for _,state:=range []string{"","held_active_or_unknown_native_job","held_configured_native_backup_policy"}{
		n.State=state
		if err:=validateADOwnershipObservation(l,n);err==nil{t.Fatalf("native ownership %q accepted",state)}
	}
}
