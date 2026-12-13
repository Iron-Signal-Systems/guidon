// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

const sharedCaptureMutexName = `Global\IronSignalSystems.Guidon.LocalCapture.v1`
const sharedMutexAccess = 0x00120001 // SYNCHRONIZE | READ_CONTROL | MUTEX_MODIFY_STATE

// A mutex is owned by an OS thread, not a goroutine. Acquire and release
// must occur in the same goroutine. No asynchronous handoff is supported.
type captureOwnershipLock struct {
	handle syscall.Handle
	owned bool
}

func mutexSDDL(sid string)string{
	return "O:"+sid+"D:P(A;;0x1f0001;;;SY)(A;;0x1f0001;;;BA)(A;;0x120001;;;"+sid+")"
}

// Compare the native-normalized owner and protected allow-only DACL.
// The worker owns this ephemeral object; this is cooperative exclusion,
// not an immutable trust boundary against the worker or administrators.
func mutexDescriptorParts(s string)(string,[]string,error){
	i:=strings.Index(s,"D:P")
	if !strings.HasPrefix(s,"O:")||i<=2{return "",nil,fmt.Errorf("mutex descriptor lacks owner or protected DACL")}
	owner:=s[:i]
	aces,ok:=protectedAllowDACL("O:BAD:P"+s[i+3:])
	if !ok{return "",nil,fmt.Errorf("unsupported mutex DACL")}
	sort.Strings(aces)
	return owner,aces,nil
}

func verifyCaptureMutexACL(handle syscall.Handle,want uintptr)error{
	get:=registryAPI.NewProc("GetSecurityInfo")
	free:=kernel.NewProc("LocalFree")
	if err:=get.Find();err!=nil{return err}
	if err:=free.Find();err!=nil{return err}
	var actual uintptr
	rc,_,_:=get.Call(uintptr(handle),6,ownerDACLInfo,0,0,0,0,uintptr(unsafe.Pointer(&actual))) // SE_KERNEL_OBJECT
	if rc!=0{return fmt.Errorf("mutex GetSecurityInfo: %w",syscall.Errno(rc))}
	if actual==0{return fmt.Errorf("null mutex descriptor")}
	defer free.Call(actual)
	a,err:=descriptorString(actual)
	if err!=nil{return err}
	b,err:=descriptorString(want)
	if err!=nil{return err}
	ao,aa,err:=mutexDescriptorParts(a)
	if err!=nil{return err}
	bo,ba,err:=mutexDescriptorParts(b)
	if err!=nil{return err}
	if ao!=bo||len(aa)!=len(ba){return fmt.Errorf("capture mutex owner or ACL mismatch")}
	for i:=range aa{if aa[i]!=ba[i]{return fmt.Errorf("capture mutex ACL mismatch")}}
	return nil
}

func acquireSharedCaptureLock(sid string)(*captureOwnershipLock,error){
	return acquireCaptureMutex(sharedCaptureMutexName,sid)
}

// CreateMutexExW atomically creates or opens the same named mutex.
// An existing object is accepted only after owner/DACL verification.
// WAIT_ABANDONED is refused for this attempt; persistent claims must
// still be reconciled. A disappeared mutex is not crash-history proof.
// https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-createmutexexw
// https://learn.microsoft.com/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject
func acquireCaptureMutex(name,sid string)(lock *captureOwnershipLock,err error){
	if err:=canonicalSID(sid);err!=nil{return nil,err}
	runtime.LockOSThread()
	keepThread:=false
	defer func(){if !keepThread{runtime.UnlockOSThread()}}()
	convert:=registryAPI.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	create:=kernel.NewProc("CreateMutexExW")
	wait:=kernel.NewProc("WaitForSingleObject")
	release:=kernel.NewProc("ReleaseMutex")
	free:=kernel.NewProc("LocalFree")
	for _,p:=range []*syscall.LazyProc{convert,create,wait,release,free}{if err:=p.Find();err!=nil{return nil,err}}
	s,err:=syscall.UTF16PtrFromString(mutexSDDL(sid))
	if err!=nil{return nil,err}
	var sd uintptr
	rc,_,e:=convert.Call(uintptr(unsafe.Pointer(s)),1,uintptr(unsafe.Pointer(&sd)),0)
	runtime.KeepAlive(s)
	if rc==0||sd==0{return nil,fmt.Errorf("capture mutex descriptor: %w",e)}
	defer free.Call(sd)
	n,err:=syscall.UTF16PtrFromString(name)
	if err!=nil{return nil,err}
	type securityAttributes struct{
		Length uint32
		Descriptor uintptr
		Inherit uint32
	}
	sa:=securityAttributes{Descriptor:sd}
	sa.Length=uint32(unsafe.Sizeof(sa))
	h,_,e:=create.Call(uintptr(unsafe.Pointer(&sa)),uintptr(unsafe.Pointer(n)),0,sharedMutexAccess)
	runtime.KeepAlive(&sa)
	runtime.KeepAlive(n)
	if h==0{return nil,fmt.Errorf("capture mutex creation/open: %w",e)}
	handle:=syscall.Handle(h)
	defer func(){if !keepThread{err=errors.Join(err,syscall.CloseHandle(handle))}}()
	if err:=verifyCaptureMutexACL(handle,sd);err!=nil{return nil,err}
	rc,_,e=wait.Call(h,0)
	switch rc{
	case 0: // WAIT_OBJECT_0
		keepThread=true
		return &captureOwnershipLock{handle:handle,owned:true},nil
	case 0x80: // WAIT_ABANDONED: we now own it, but refuse execution.
		ok,_,re:=release.Call(h)
		if ok==0{return nil,fmt.Errorf("abandoned capture mutex release failed: %w",re)}
		return nil,fmt.Errorf("abandoned capture mutex; reconcile persistent state")
	case 0x102:
		return nil,fmt.Errorf("another Guidon capture holds exclusive ownership")
	default:
		return nil,fmt.Errorf("capture mutex wait returned %#x: %w",rc,e)
	}
}

func (l *captureOwnershipLock)close()error{
	if l==nil||!l.owned||l.handle==0{return fmt.Errorf("capture mutex not owned")}
	h:=l.handle
	l.handle=0
	l.owned=false
	defer runtime.UnlockOSThread()
	rc,_,e:=kernel.NewProc("ReleaseMutex").Call(uintptr(h))
	var err error
	if rc==0{err=fmt.Errorf("capture mutex release: %w",e)}
	return errors.Join(err,syscall.CloseHandle(h))
}
