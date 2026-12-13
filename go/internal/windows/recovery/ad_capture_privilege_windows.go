// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// Use only the two existing privileges required for complete native
// backup reads. No account right assignment, primary-token modification,
// administrator membership, SeRestorePrivilege or debug privilege.
// https://learn.microsoft.com/windows/win32/secauthz/sacl-access-right
// https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges
func enableADReadPrivileges(t syscall.Token)error{
	lookup:=registryAPI.NewProc("LookupPrivilegeValueW")
	adjust:=registryAPI.NewProc("AdjustTokenPrivileges")
	if err:=lookup.Find();err!=nil{return err}
	if err:=adjust.Find();err!=nil{return err}
	type privilegePair struct{
		Count uint32
		Entries [2]tokenPrivilege
	}
	p:=privilegePair{Count:2}
	for i,name:=range []string{"SeBackupPrivilege","SeSecurityPrivilege"}{
		n,err:=syscall.UTF16PtrFromString(name)
		if err!=nil{return err}
		rc,_,e:=lookup.Call(0,uintptr(unsafe.Pointer(n)),uintptr(unsafe.Pointer(&p.Entries[i])))
		runtime.KeepAlive(n)
		if rc==0{return fmt.Errorf("lookup %s: %w",name,e)}
		p.Entries[i].Attributes=2
	}
	rc,_,e:=adjust.Call(uintptr(t),0,uintptr(unsafe.Pointer(&p)),0,0,0)
	runtime.KeepAlive(&p)
	if rc==0||e!=syscall.Errno(0){return fmt.Errorf("enable existing AD backup/security privileges: %w",e)}
	return nil
}

// Run a synchronous read-only shadow operation on a disposable OS thread
// with an impersonation token derived from the process identity. Never
// replace an existing thread identity. No COM/VSS requester calls occur
// here. The thread exits locked even if RevertToSelf fails.
func adReadOnThread(read func()error)(err error){
	open:=registryAPI.NewProc("OpenThreadToken")
	impersonate:=registryAPI.NewProc("ImpersonateSelf")
	revert:=registryAPI.NewProc("RevertToSelf")
	for _,p:=range []*syscall.LazyProc{open,impersonate,revert}{if err:=p.Find();err!=nil{return err}}
	thread:=^uintptr(1)
	var token syscall.Token
	rc,_,e:=open.Call(thread,syscall.TOKEN_QUERY,1,uintptr(unsafe.Pointer(&token)))
	if rc!=0{return errors.Join(fmt.Errorf("existing thread token refused"),token.Close())}
	if e!=noThreadToken{return fmt.Errorf("inspect thread identity: %w",e)}
	rc,_,e=impersonate.Call(2)
	if rc==0{return fmt.Errorf("temporary AD read token: %w",e)}
	defer func(){
		rc,_,e:=revert.Call()
		if rc==0{err=errors.Join(err,fmt.Errorf("revert temporary AD read token: %w",e))}
	}()
	rc,_,e=open.Call(thread,syscall.TOKEN_QUERY|syscall.TOKEN_ADJUST_PRIVILEGES,1,uintptr(unsafe.Pointer(&token)))
	if rc==0{return fmt.Errorf("open temporary AD read token: %w",e)}
	defer func(){err=errors.Join(err,token.Close())}()
	if err:=enableADReadPrivileges(token);err!=nil{return err}
	return read()
}

func withADReadToken(read func()error)error{
	if read==nil{return fmt.Errorf("AD read operation required")}
	done:=make(chan error,1)
	go func(){
		runtime.LockOSThread()
		// Do not unlock: discard this thread on goroutine exit.
		done<-adReadOnThread(read)
	}()
	return <-done
}

