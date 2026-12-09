// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const captureStateRegistry=`SOFTWARE\Iron Signal Systems\Guidon\LocalCapture\State`
const key64View=0x0100

var registryAPI=syscall.NewLazyDLL("advapi32.dll")

// localReservation is a process-local handle to permanent single-use state.
// A reservation is never deleted or reused by this implementation.
type localReservation struct {
	operation syscall.Handle
	record reservationRecord
	last captureStage
	processID int
	failed bool
}

func openStateParent(name string) (syscall.Handle,error) {
	var key syscall.Handle
	path,err:=syscall.UTF16PtrFromString(captureStateRegistry+`\`+name)
	if err!=nil {return 0,err}
	// Do not create the root or provision ACLs at execution time.
	if err:=syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE,path,0,syscall.KEY_CREATE_SUB_KEY|syscall.KEY_QUERY_VALUE|key64View,&key);err!=nil {
		return 0,fmt.Errorf("pre-provisioned capture state %s: %w",name,err)
	}
	return key,nil
}

// createStateKey creates a new nonvolatile key and writes one binary record.
// Any partial key remains a permanent hold. No existing key is modified.
func createStateKey(parent syscall.Handle,name string,record []byte) (syscall.Handle,error) {
	if len(record)==0 || len(record)>maxPolicyBytes {return 0,fmt.Errorf("invalid state record size")}
	create:=registryAPI.NewProc("RegCreateKeyExW")
	set:=registryAPI.NewProc("RegSetValueExW")
	flush:=registryAPI.NewProc("RegFlushKey")
	for _,p:=range []*syscall.LazyProc{create,set,flush} {if err:=p.Find();err!=nil {return 0,err}}
	n,err:=syscall.UTF16PtrFromString(name)
	if err!=nil {return 0,err}
	value,_:=syscall.UTF16PtrFromString("Record")
	var child syscall.Handle
	var disposition uint32
	rc,_,_:=create.Call(uintptr(parent),uintptr(unsafe.Pointer(n)),0,0,0,syscall.KEY_SET_VALUE|syscall.KEY_CREATE_SUB_KEY|syscall.KEY_QUERY_VALUE|key64View,0,uintptr(unsafe.Pointer(&child)),uintptr(unsafe.Pointer(&disposition)))
	runtime.KeepAlive(n)
	if rc!=0 {return 0,fmt.Errorf("RegCreateKeyExW: %w",syscall.Errno(rc))}
	if disposition!=1 {
		syscall.RegCloseKey(child)
		return 0,fmt.Errorf("state key already exists or disposition unknown; hold retained")
	}
	rc,_,_ = set.Call(uintptr(child),uintptr(unsafe.Pointer(value)),0,syscall.REG_BINARY,uintptr(unsafe.Pointer(&record[0])),uintptr(len(record)))
	runtime.KeepAlive(value)
	runtime.KeepAlive(record)
	if rc==0 {rc,_,_=flush.Call(uintptr(child))}
	if rc!=0 {
		syscall.RegCloseKey(child)
		return 0,fmt.Errorf("registry record write/flush failed; partial key retained: %w",syscall.Errno(rc))
	}
	return child,nil
}

// reserveLocalCapture requires an independently provisioned, verified ACL
// boundary. It does not establish that boundary or verify policy authority.
// A host-local registry claim cannot exclude external WSB users or storage
// administrators. The function is intentionally not reachable from the CLI.
func reserveLocalCapture(p CapturePolicy,policySHA,diskID string,now time.Time) (*localReservation,error) {
	r,err:=newReservationRecord(p,policySHA,diskID,now)
	if err!=nil {return nil,err}
	b,err:=json.Marshal(r)
	if err!=nil {return nil,err}
	ops,err:=openStateParent("Operations")
	if err!=nil {return nil,err}
	defer syscall.RegCloseKey(ops)
	dest,err:=openStateParent("Destinations")
	if err!=nil {return nil,err}
	defer syscall.RegCloseKey(dest)
	// Consume the operation ID before attempting disk custody. A conflict
	// consumes the ID too; never retry automatically.
	op,err:=createStateKey(ops,r.OperationID,b)
	if err!=nil {return nil,err}
	// Reserve the disk ID, not the drive letter or mutable disk number.
	disk,err:=createStateKey(dest,strings.ToLower(r.DestinationDiskID),b)
	if err!=nil {syscall.RegCloseKey(op);return nil,err}
	if err:=syscall.RegCloseKey(disk);err!=nil {syscall.RegCloseKey(op);return nil,err}
	l:=&localReservation{operation:op,record:r}
	if err:=l.writeStage(stageReserved,0,nil,now);err!=nil {l.close();return nil,err}
	return l,nil
}

func (l *localReservation) writeStage(next captureStage,pid int,exit *int,now time.Time) error {
	if l==nil || l.operation==0 || l.failed {return fmt.Errorf("reservation unavailable or held")}
	if (l.last=="" && next!=stageReserved) || (l.last!="" && !nextStage(l.last,next)) {
		return fmt.Errorf("invalid operation transition")
	}
	if (next==stageExitZero || next==stageExitFailed) && pid!=l.processID {return fmt.Errorf("native process identity changed")}
	b,err:=encodeStage(stageRecord{l.record.OperationID,next,now.UTC(),pid,exit})
	if err!=nil {return err}
	key,err:=createStateKey(l.operation,string(next),b)
	if err!=nil {l.failed=true;return err}
	if err:=syscall.RegCloseKey(key);err!=nil {l.failed=true;return err}
	l.last=next
	if next==stageStarted {l.processID=pid}
	return nil
}

func (l *localReservation) close() error {
	if l==nil || l.operation==0 {return nil}
	err:=syscall.RegCloseKey(l.operation)
	l.operation=0
	return err
}
