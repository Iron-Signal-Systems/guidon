// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// First-capture root profile. Administrators own the protected ACL;
// the worker may list, create, read and write inherited members, but
// no DELETE, WRITE_DAC or WRITE_OWNER is granted by this ACL.
// The worker and administrators remain trusted; this is not WORM.
func adDestinationSDDL(sid string)string{
	return "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1201bf;;;"+sid+")"
}

// Validate the exact native-normalized descriptor. No automatic ACL
// repair, reformatting, or privilege changes. The administrator must
// independently establish this profile on a new dedicated destination.
func verifyADDestinationCustody(root,sid string)(err error){
	if err:=canonicalSID(sid);err!=nil{return err}
	g,err:=guidRoot(root)
	if err!=nil||root!=g||len(root)!=49{return fmt.Errorf("canonical recovery volume root required")}
	p,err:=syscall.UTF16PtrFromString(g)
	if err!=nil{return err}
	handle,err:=syscall.CreateFile(p,0x20000|0x80,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,syscall.CloseHandle(handle))}()
	var info syscall.ByHandleFileInformation
	if err:=syscall.GetFileInformationByHandle(handle,&info);err!=nil{return err}
	if info.FileAttributes&0x10==0||info.FileAttributes&0x400!=0{return fmt.Errorf("recovery root not ordinary")}
	get:=registryAPI.NewProc("GetSecurityInfo")
	convert:=registryAPI.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	free:=kernel.NewProc("LocalFree")
	for _,p:=range []*syscall.LazyProc{get,convert,free}{if err:=p.Find();err!=nil{return err}}
	var actual,want uintptr
	rc,_,_:=get.Call(uintptr(handle),1,ownerDACLInfo,0,0,0,0,uintptr(unsafe.Pointer(&actual)))
	if actual!=0{defer free.Call(actual)}
	if rc!=0||actual==0{return fmt.Errorf("recovery root security descriptor: %w",syscall.Errno(rc))}
	s,err:=syscall.UTF16PtrFromString(adDestinationSDDL(sid))
	if err!=nil{return err}
	rc,_,e:=convert.Call(uintptr(unsafe.Pointer(s)),1,uintptr(unsafe.Pointer(&want)),0)
	runtime.KeepAlive(s)
	if want!=0{defer free.Call(want)}
	if rc==0||want==0{return fmt.Errorf("recovery root expected ACL conversion: %w",e)}
	a,err:=descriptorString(actual)
	if err!=nil{return err}
	b,err:=descriptorString(want)
	if err!=nil{return err}
	// Windows may mark an explicitly protected DACL as auto-inherited.
	// Compare the exact remaining descriptor, including all ACEs.
	if !sameADDestinationACL(a,b){return fmt.Errorf("recovery root owner/DACL differs from dedicated custody profile")}
	return nil
}

// AI is a DACL control flag, not an inherited ACE or a grant of
// access. Accept the flag Windows adds to a protected root after
// Set-Acl. Refuse an unprotected DACL, additional flags, changed
// owner, changed ACE flags, ordering, trustees or rights.
// Both inputs are native owner/DACL-only SDDL projections.
func sameADDestinationACL(actual,expected string)bool{
	normalize:=func(s string)string{
		if strings.HasPrefix(s,"O:BAD:PAI("){
			return "O:BAD:P("+strings.TrimPrefix(s,"O:BAD:PAI(")
		}
		return s
	}
	return strings.HasPrefix(expected,"O:BAD:P(")&&normalize(actual)==expected
}
