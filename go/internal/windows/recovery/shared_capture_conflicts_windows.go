// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
)

// checkLegacyAgainstADClaims checks every AD record, not just the disk
// index: an interrupted operation may not yet have its destination key.
func checkLegacyAgainstADClaims(records map[adReplayKey][]byte,sid,operation,disk string)error{
	if !nonzeroUUID(operation,true)||!nonzeroUUID(disk,false){return fmt.Errorf("invalid legacy capture identity")}
	if _,err:=reconcileADReplayClaims(records,sid);err!=nil{return err}
	for key,raw:=range records{
		if key.Parent!="Operations"{continue}
		r,err:=decodeADReplayRecord(raw)
		if err!=nil{return err}
		if strings.EqualFold(r.DestinationDiskID,disk)||r.OperationID==operation||r.JobID==operation||r.ApprovalID==operation{
			return fmt.Errorf("legacy capture conflicts with permanent AD claim")
		}
	}
	return nil
}

// The shared mutex must already be owned. A completely absent AD state
// root is permitted for legacy-only deployments. A present but incomplete
// or inaccessible namespace is held, never treated as empty.
func inspectLegacyADConflict(sid,operation,disk string)(err error){
	p,err:=syscall.UTF16PtrFromString(adCaptureStateRegistry)
	if err!=nil{return err}
	var root syscall.Handle
	err=syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE,p,0,syscall.KEY_QUERY_VALUE|key64View,&root)
	if errors.Is(err,syscall.ERROR_FILE_NOT_FOUND)||errors.Is(err,syscall.ERROR_PATH_NOT_FOUND){return nil}
	if err!=nil{return err}
	if err:=syscall.RegCloseKey(root);err!=nil{return err}
	parents,err:=openADReplayParents(sid,syscall.KEY_ENUMERATE_SUB_KEYS|syscall.KEY_QUERY_VALUE)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,closeADReplayParents(parents))}()
	records,err:=readADReplayParents(parents)
	if err!=nil{return err}
	return checkLegacyAgainstADClaims(records,sid,operation,disk)
}
