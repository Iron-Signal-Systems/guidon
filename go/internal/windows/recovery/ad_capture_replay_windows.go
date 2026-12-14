// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"syscall"
)

const adCaptureTrustRegistry=`SOFTWARE\Iron Signal Systems\Guidon\LocalADCapture\Trust`
const adCaptureStateRegistry=`SOFTWARE\Iron Signal Systems\Guidon\LocalADCapture\State`

var adReplayParents=[]string{"Operations","Jobs","Approvals","Nonces","Destinations"}

// loadADProvisionedTrust reads only the separate AD trust anchor. It does
// not accept caller-supplied keys, fall back to legacy keys, or provision
// anything. The protected owner/DACL is checked by the existing native code.
func loadADProvisionedTrust(sid string)(out ADCaptureTrust,err error){
	if err:=canonicalSID(sid);err!=nil{return out,err}
	k,err:=openProtectedRegistry(adCaptureTrustRegistry,trustSDDL(sid),syscall.KEY_QUERY_VALUE)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,syscall.RegCloseKey(k))}()
	read:=func(keyName,pinName string)(ed25519.PublicKey,string,error){
		key,err:=readRegistryBinary(k,keyName,ed25519.PublicKeySize)
		if err!=nil{return nil,"",err}
		pin,err:=readRegistryBinary(k,pinName,71)
		if err!=nil{return nil,"",err}
		if !validDigest(string(pin))||digest(key)!=string(pin){return nil,"",fmt.Errorf("AD trust pin mismatch: %s",pinName)}
		return ed25519.PublicKey(key),string(pin),nil
	}
	out.JobKey,out.JobPin,err=read("JobPublicKey","JobKeyPin")
	if err!=nil{return out,err}
	out.ApprovalKey,out.ApprovalPin,err=read("ApprovalPublicKey","ApprovalKeyPin")
	if err!=nil{return out,err}
	if out.JobPin==out.ApprovalPin||out.JobKey.Equal(out.ApprovalKey){return out,fmt.Errorf("AD trust authorities must be distinct")}
	return out,nil
}

func openADReplayParents(sid string,access uint32)(map[string]syscall.Handle,error){
	if err:=canonicalSID(sid);err!=nil{return nil,err}
	parents:=make(map[string]syscall.Handle)
	for _,name:=range adReplayParents{
		k,err:=openProtectedRegistry(adCaptureStateRegistry+`\`+name,stateSDDL(sid),access)
		if err!=nil{return nil,errors.Join(err,closeADReplayParents(parents))}
		parents[name]=k
	}
	return parents,nil
}

func closeADReplayParents(parents map[string]syscall.Handle)error{
	var err error
	for _,k:=range parents{err=errors.Join(err,syscall.RegCloseKey(k))}
	return err
}

// inspectADReplayParents is read-only. It requires external serialization
// against writers; it is not an atomic registry transaction.
func readADReplayParents(parents map[string]syscall.Handle)(map[adReplayKey][]byte,error){
	records:=make(map[adReplayKey][]byte)
	for _,name:=range adReplayParents{
		parent,ok:=parents[name]
		if !ok{return nil,fmt.Errorf("missing AD replay namespace")}
		names,err:=stateNames(parent,maxStateKeys)
		if err!=nil{return nil,err}
		for _,child:=range names{
			k,err:=openStateChild(parent,child)
			if err!=nil{return nil,err}
			raw,re:=stateRecordBytes(k)
			_,ne:=stateNames(k,0)
			ce:=syscall.RegCloseKey(k)
			if err:=errors.Join(re,ne,ce);err!=nil{return nil,err}
			records[adReplayKey{name,child}]=raw
		}
	}
	return records,nil
}

func inspectADReplayParents(parents map[string]syscall.Handle,sid string)(int,error){
	records,err:=readADReplayParents(parents)
	if err!=nil{return 0,err}
	return reconcileADReplayClaims(records,sid)
}

// reserveADReplayRecord is deliberately unreachable from any executable.
// The future caller must establish live authorization and shared ownership
// with the legacy capture profile before using these permanent claims.
// Separate AD registry state does not itself exclude legacy WSB or admins.
func reserveADReplayRecord(r adReplayRecord)(err error){
	return reserveADReplayRecordWithHistory(r,adClosedHistory{})
}

// Require the same immutable history reviewed under the shared ownership
// mutex. A partial or changed claim cannot be used to reserve a new job.
func reserveADReplayRecordWithHistory(r adReplayRecord,history adClosedHistory)(err error){
	if err:=r.validate();err!=nil{return err}
	parents,err:=openADReplayParents(r.WorkerSID,syscall.KEY_CREATE_SUB_KEY|syscall.KEY_QUERY_VALUE|syscall.KEY_ENUMERATE_SUB_KEYS)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,closeADReplayParents(parents))}()
	records,err:=readADReplayParents(parents)
	if err!=nil{return err}
	if _,err:=checkADReplayUnused(r,records);err!=nil{return err}
	if len(records)!=len(history.records){return fmt.Errorf("AD history changed before reservation")}
	for k,raw:=range history.records{
		if !bytes.Equal(records[k],raw){return fmt.Errorf("AD history record changed before reservation")}
	}
	if err:=writeADReplayClaims(r,func(key adReplayKey,raw []byte)error{
		parent,ok:=parents[key.Parent]
		if !ok{return fmt.Errorf("missing replay parent")}
		child,err:=createStateKey(parent,key.Name,raw)
		if err!=nil{return err}
		return syscall.RegCloseKey(child)
	});err!=nil{return err}
	_,err=inspectADReplayParents(parents,r.WorkerSID)
	return err
}
