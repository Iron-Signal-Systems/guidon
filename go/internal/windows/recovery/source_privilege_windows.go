// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const noThreadToken syscall.Errno=1008

type metadataPrivilege struct {
	Count uint32
	Entry tokenPrivilege
}

// withBackupMetadataToken is limited to source metadata resolution. It
// never modifies the primary process token or enables SeRestorePrivilege.
func withBackupMetadataToken(observe func()(string,string,error)) (string,string,error) {
	type result struct {final,volume string; err error}
	done:=make(chan result,1)
	go func(){
		runtime.LockOSThread()
		// Intentionally do not unlock. The dedicated goroutine exits and
		// its OS thread is discarded even if RevertToSelf fails.
		var r result
		r.final,r.volume,r.err=backupMetadataOnThread(observe)
		done<-r
	}()
	r:=<-done
	return r.final,r.volume,r.err
}

func backupMetadataOnThread(observe func()(string,string,error)) (final,volume string,err error) {
	api:=syscall.NewLazyDLL("advapi32.dll")
	open:=api.NewProc("OpenThreadToken")
	impersonate:=api.NewProc("ImpersonateSelf")
	revert:=api.NewProc("RevertToSelf")
	lookup:=api.NewProc("LookupPrivilegeValueW")
	adjust:=api.NewProc("AdjustTokenPrivileges")
	for _,p:=range []*syscall.LazyProc{open,impersonate,revert,lookup,adjust} {
		if err:=p.Find();err!=nil{return "","",err}
	}
	// GetCurrentThread pseudo-handle (-2). Never replace an existing
	// impersonation identity with the process identity.
	thread:=^uintptr(1)
	var t syscall.Token
	rc,_,e:=open.Call(thread,syscall.TOKEN_QUERY,1,uintptr(unsafe.Pointer(&t)))
	if rc!=0 {t.Close();return "","",fmt.Errorf("unexpected existing thread token")}
	if e!=noThreadToken {return "","",fmt.Errorf("inspect thread token: %w",e)}
	rc,_,e=impersonate.Call(2) // SecurityImpersonation, current process identity.
	if rc==0{return "","",fmt.Errorf("ImpersonateSelf: %w",e)}
	defer func(){
		rc,_,e:=revert.Call()
		if rc==0 {final="";volume="";err=fmt.Errorf("RevertToSelf after source metadata: %w",e)}
	}()
	rc,_,e=open.Call(thread,syscall.TOKEN_QUERY|syscall.TOKEN_ADJUST_PRIVILEGES,1,uintptr(unsafe.Pointer(&t)))
	if rc==0{return "","",fmt.Errorf("open temporary metadata token: %w",e)}
	defer t.Close()
	name,_:=syscall.UTF16PtrFromString("SeBackupPrivilege")
	var p metadataPrivilege
	p.Count=1
	rc,_,e=lookup.Call(0,uintptr(unsafe.Pointer(name)),uintptr(unsafe.Pointer(&p.Entry)))
	runtime.KeepAlive(name)
	if rc==0{return "","",fmt.Errorf("LookupPrivilegeValueW: %w",e)}
	p.Entry.Attributes=2 // SE_PRIVILEGE_ENABLED
	rc,_,e=adjust.Call(uintptr(t),0,uintptr(unsafe.Pointer(&p)),0,0,0)
	runtime.KeepAlive(&p)
	// AdjustTokenPrivileges may return TRUE with ERROR_NOT_ALL_ASSIGNED.
	if rc==0 || e!=syscall.Errno(0){return "","",fmt.Errorf("enable existing SeBackupPrivilege: %w",e)}
	return observe()
}
