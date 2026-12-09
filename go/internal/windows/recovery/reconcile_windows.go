// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"syscall"
	"time"
)

const maxStateKeys=4096

func stateNames(k syscall.Handle,limit int) ([]string,error) {
	var out []string
	for i:=0;i<=limit;i++ {
		var name [256]uint16
		n:=uint32(len(name))
		err:=syscall.RegEnumKeyEx(k,uint32(i),&name[0],&n,nil,nil,nil,nil)
		if err==syscall.Errno(259) {sort.Strings(out);return out,nil}
		if err!=nil {return nil,err}
		if i==limit || n==0 || n>=uint32(len(name)) {return nil,fmt.Errorf("registry state inventory exceeds bounds")}
		out=append(out,syscall.UTF16ToString(name[:n]))
	}
	return nil,fmt.Errorf("incomplete state inventory")
}

func openStateChild(k syscall.Handle,name string) (syscall.Handle,error) {
	p,err:=syscall.UTF16PtrFromString(name)
	if err!=nil {return 0,err}
	var child syscall.Handle
	err=syscall.RegOpenKeyEx(k,p,0,syscall.KEY_QUERY_VALUE|syscall.KEY_ENUMERATE_SUB_KEYS|key64View,&child)
	return child,err
}

func stateRecordBytes(k syscall.Handle) ([]byte,error) {
	n,_:=syscall.UTF16PtrFromString("Record")
	var kind,size uint32
	if err:=syscall.RegQueryValueEx(k,n,nil,&kind,nil,&size);err!=nil {return nil,err}
	if kind!=syscall.REG_BINARY || size==0 || size>maxPolicyBytes {return nil,fmt.Errorf("invalid state record type or size")}
	return readRegistryBinary(k,"Record",size)
}

type operationObservation struct {
	record reservationRecord
	raw []byte
	last captureStage
}

func observeOperation(parent syscall.Handle,name string) (operationObservation,error) {
	var o operationObservation
	k,err:=openStateChild(parent,name)
	if err!=nil {return o,err}
	defer syscall.RegCloseKey(k)
	o.raw,err=stateRecordBytes(k)
	if err!=nil {return o,err}
	o.record,err=decodeReservation(o.raw)
	if err!=nil || o.record.OperationID!=name {return o,fmt.Errorf("invalid operation record %s",name)}
	names,err:=stateNames(k,7)
	if err!=nil {return o,err}
	stages:=map[captureStage]stageRecord{}
	var catalogRaw []byte
	for _,n:=range names {
		child,err:=openStateChild(k,n)
		if err!=nil {return o,err}
		raw,readErr:=stateRecordBytes(child)
		nested,enumErr:=stateNames(child,0)
		closeErr:=syscall.RegCloseKey(child)
		if readErr!=nil || enumErr!=nil || closeErr!=nil || len(nested)!=0 {return o,fmt.Errorf("invalid stage key %s",n)}
		if n=="catalog_evidence" {catalogRaw=raw;continue}
		s,err:=decodeStage(raw)
		if err!=nil || string(s.Stage)!=n {return o,fmt.Errorf("invalid stage record %s",n)}
		stages[s.Stage]=s
	}
	o.last,err=reconcileStages(o.record,stages)
	if err!=nil {return o,err}
	if catalogRaw!=nil {
		if o.last!=stageExitZero {return o,fmt.Errorf("catalog evidence without native exit zero")}
		var e CatalogEvidence
		if err:=json.Unmarshal(catalogRaw,&e);err!=nil {return o,err}
		canonical,err:=json.Marshal(e)
		if err!=nil || !bytes.Equal(canonical,catalogRaw) ||
			e.OperationID!=o.record.OperationID || e.PlanSHA256!=o.record.PlanSHA256 ||
			e.DestinationGUID!=o.record.DestinationGUID || e.DestinationDiskID!=o.record.DestinationDiskID ||
			e.State!="catalog_scope_matches_integrity_unverified" || e.Coverage.State!="volume_set_matches" ||
			len(e.Coverage.Missing)!=0 || len(e.Coverage.Unexpected)!=0 ||
			e.ObservedUTC.Before(stages[stageExitZero].ObservedUTC) {return o,fmt.Errorf("invalid catalog evidence binding")}
		// Do not elevate startup state from catalog evidence alone.
	}
	return o,nil
}

func observeDestination(parent syscall.Handle,name string) (reservationRecord,[]byte,error) {
	var r reservationRecord
	k,err:=openStateChild(parent,name)
	if err!=nil {return r,nil,err}
	defer syscall.RegCloseKey(k)
	if _,err:=stateNames(k,0);err!=nil {return r,nil,err}
	raw,err:=stateRecordBytes(k)
	if err!=nil {return r,nil,err}
	r,err=decodeReservation(raw)
	if err!=nil || r.DestinationDiskID!=name {return r,nil,fmt.Errorf("invalid destination record %s",name)}
	return r,raw,nil
}

// InspectCaptureState is a read-only service probe. It assumes no concurrent
// administrative mutations or active capture; it does not acquire custody.
func InspectCaptureState(expectedSID,diskID string) (StateObservation,error) {
	pin,err:=InspectProvisionedCaptureTrust(expectedSID)
	if err!=nil {return StateObservation{},err}
	return inspectCaptureState(expectedSID,diskID,pin)
}

func inspectCaptureState(expectedSID,diskID,pin string) (StateObservation,error) {
	s:=StateObservation{TargetDiskID:diskID,TargetState:"not_established",AuthorityPin:pin}
	if !uuid(diskID,false) {return s,fmt.Errorf("invalid target disk GUID")}
	ops,err:=openProtectedRegistry(captureStateRegistry+`\Operations`,stateSDDL(expectedSID),syscall.KEY_ENUMERATE_SUB_KEYS|syscall.KEY_QUERY_VALUE)
	if err!=nil {return s,err}
	defer syscall.RegCloseKey(ops)
	dest,err:=openProtectedRegistry(captureStateRegistry+`\Destinations`,stateSDDL(expectedSID),syscall.KEY_ENUMERATE_SUB_KEYS|syscall.KEY_QUERY_VALUE)
	if err!=nil {return s,err}
	defer syscall.RegCloseKey(dest)
	on,err:=stateNames(ops,maxStateKeys)
	if err!=nil {return s,err}
	dn,err:=stateNames(dest,maxStateKeys)
	if err!=nil {return s,err}
	s.OperationCount=len(on)
	s.DestinationCount=len(dn)
	operations:=map[string]operationObservation{}
	matched:=map[string]bool{}
	s.TargetState="no_local_claim_observed"
	for _,n:=range on {
		o,err:=observeOperation(ops,n)
		if err!=nil {s.InconsistentCount++;continue}
		operations[n]=o
	}
	for _,n:=range dn {
		r,raw,err:=observeDestination(dest,n)
		o,ok:=operations[r.OperationID]
		if err!=nil || !ok || !bytes.Equal(raw,o.raw) {
			s.InconsistentCount++
			if n==diskID {s.TargetState="held_unknown_or_incomplete"}
			continue
		}
		matched[r.OperationID]=true
		if n==diskID {
			s.TargetOperationID=r.OperationID
			s.TargetLastStage=string(o.last)
			s.TargetState=restartDisposition(o.last)
		}
	}
	for id,o:=range operations {
		if !matched[id] {
			s.InconsistentCount++
			if o.record.DestinationDiskID==diskID {s.TargetState="held_unknown_or_incomplete"}
		}
	}
	// Do not advertise an unused disk when unreadable or mismatched state
	// might conceal a claim. Even healthy claims remain permanent holds.
	if s.InconsistentCount!=0 {s.TargetState="held_state_inconsistent"}
	s.ObservedUTC=time.Now().UTC()
	return s,nil
}
