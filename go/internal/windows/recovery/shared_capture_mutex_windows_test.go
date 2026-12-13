// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"syscall"
	"testing"
	"time"
)

func TestLegacyADClaimConflict(t *testing.T){
	r:=testADReplayRecord(t)
	records:=map[adReplayKey][]byte{}
	op:="019b0000-0000-7000-8000-000000000004"
	disk:="22222222-2222-4222-8222-222222222222"
	if err:=checkLegacyAgainstADClaims(records,r.WorkerSID,op,disk);err!=nil{t.Fatal(err)}
	if err:=writeADReplayClaims(r,func(k adReplayKey,b []byte)error{records[k]=b;return nil});err!=nil{t.Fatal(err)}
	if err:=checkLegacyAgainstADClaims(records,r.WorkerSID,op,r.DestinationDiskID);err==nil{t.Fatal("AD disk conflict accepted")}
	if err:=checkLegacyAgainstADClaims(records,r.WorkerSID,r.OperationID,disk);err==nil{t.Fatal("AD operation conflict accepted")}
	if err:=checkLegacyAgainstADClaims(records,r.WorkerSID,op,disk);err!=nil{t.Fatal(err)}
	delete(records,adReplayKey{"Destinations",r.DestinationDiskID})
	if err:=checkLegacyAgainstADClaims(records,r.WorkerSID,op,disk);err==nil{t.Fatal("partial AD state accepted")}
}

func TestNativeCaptureMutexContention(t *testing.T){
	token,err:=syscall.OpenCurrentProcessToken()
	if err!=nil{t.Fatal(err)}
	defer token.Close()
	user,err:=token.GetTokenUser()
	if err!=nil{t.Fatal(err)}
	sid,err:=user.User.Sid.String()
	if err!=nil{t.Fatal(err)}
	name:=fmt.Sprintf("Local\\GuidonCaptureTest-%d-%d",syscall.Getpid(),time.Now().UnixNano())
	first,err:=acquireCaptureMutex(name,sid)
	if err!=nil{t.Fatal(err)}
	result:=make(chan error,1)
	go func(){
		second,err:=acquireCaptureMutex(name,sid)
		if err==nil{_ = second.close();result<-fmt.Errorf("concurrent mutex acquisition succeeded");return}
		result<-nil
	}()
	secondErr:=<-result
	if err:=first.close();err!=nil{t.Fatal(err)}
	if secondErr!=nil{t.Fatal(secondErr)}
	third,err:=acquireCaptureMutex(name,sid)
	if err!=nil{t.Fatal(err)}
	if err:=third.close();err!=nil{t.Fatal(err)}
}
