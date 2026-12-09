// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const captureTrustRegistry=`SOFTWARE\Iron Signal Systems\Guidon\LocalCapture\Trust`
const ownerDACLInfo=0x00000005

type provisionedTrust struct {
	key ed25519.PublicKey
	pin string
}

func canonicalSID(s string) error {
	sid,err:=syscall.StringToSid(s)
	if err!=nil {return err}
	got,err:=sid.String()
	if err!=nil || got!=s {return fmt.Errorf("invalid canonical worker SID")}
	return nil
}

func trustSDDL(sid string) string {
	return "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;"+sid+")"
}

func stateSDDL(sid string) string {
	return "O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;;0x2000d;;;"+sid+")(A;CIIO;0x2001f;;;"+sid+")(A;CIIO;RC;;;OW)"
}

// descriptorString converts an owner and DACL to the Windows canonical
// SDDL representation. Compare the same representation for actual and
// expected descriptors; reject unexpected ACEs rather than approximate
// an access check by searching for trustee names.
func descriptorString(descriptor uintptr) (string,error) {
	proc:=registryAPI.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	if err:=proc.Find();err!=nil {return "",err}
	var out *uint16
	var n uint32
	rc,_,e:=proc.Call(descriptor,1,ownerDACLInfo,uintptr(unsafe.Pointer(&out)),uintptr(unsafe.Pointer(&n)))
	if rc==0 {return "",fmt.Errorf("convert registry descriptor: %w",e)}
	defer kernel.NewProc("LocalFree").Call(uintptr(unsafe.Pointer(out)))
	if out==nil || n==0 || n>32768 {return "",fmt.Errorf("invalid security descriptor string length")}
	buf:=unsafe.Slice(out,int(n))
	if buf[n-1]!=0 {return "",fmt.Errorf("unterminated security descriptor")}
	return syscall.UTF16ToString(buf[:n-1]),nil
}

func verifyRegistryACL(key syscall.Handle,expected string) error {
	get:=registryAPI.NewProc("GetSecurityInfo")
	convert:=registryAPI.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	free:=kernel.NewProc("LocalFree")
	for _,p:=range []*syscall.LazyProc{get,convert,free} {if err:=p.Find();err!=nil {return err}}
	var actual uintptr
	// SE_REGISTRY_KEY=4. Request owner and DACL only.
	rc,_,_:=get.Call(uintptr(key),4,ownerDACLInfo,0,0,0,0,uintptr(unsafe.Pointer(&actual)))
	if rc!=0 {return fmt.Errorf("GetSecurityInfo registry: %w",syscall.Errno(rc))}
	if actual==0 {return fmt.Errorf("null actual registry descriptor")}
	defer free.Call(actual)
	s,err:=syscall.UTF16PtrFromString(expected)
	if err!=nil {return err}
	var want uintptr
	rc,_,e:=convert.Call(uintptr(unsafe.Pointer(s)),1,uintptr(unsafe.Pointer(&want)),0)
	runtime.KeepAlive(s)
	if rc==0 || want==0 {return fmt.Errorf("convert expected descriptor: %w",e)}
	defer free.Call(want)
	a,err:=descriptorString(actual)
	if err!=nil {return err}
	b,err:=descriptorString(want)
	if err!=nil {return err}
	if a!=b {return fmt.Errorf("registry owner or DACL differs from protected profile")}
	return nil
}

func openProtectedRegistry(path,sddl string,access uint32) (syscall.Handle,error) {
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil {return 0,err}
	var key syscall.Handle
	if err:=syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE,p,0,access|0x20000|key64View,&key);err!=nil {return 0,err}
	if err:=verifyRegistryACL(key,sddl);err!=nil {
		syscall.RegCloseKey(key)
		return 0,fmt.Errorf("%s: %w",path,err)
	}
	return key,nil
}

func readRegistryBinary(key syscall.Handle,name string,size uint32) ([]byte,error) {
	if size==0 || size>maxPolicyBytes {return nil,fmt.Errorf("invalid registry value size")}
	n,err:=syscall.UTF16PtrFromString(name)
	if err!=nil {return nil,err}
	b:=make([]byte,size)
	var kind uint32
	length:=size
	if err:=syscall.RegQueryValueEx(key,n,nil,&kind,&b[0],&length);err!=nil {return nil,fmt.Errorf("read %s: %w",name,err)}
	if kind!=syscall.REG_BINARY || length!=size {return nil,fmt.Errorf("unexpected %s type or size",name)}
	return b,nil
}

// loadProvisionedTrust requires an independently installed key and pin,
// protected by the exact owner/DACL profile. It performs no provisioning.
func loadProvisionedTrust(sid string) (provisionedTrust,error) {
	var trust provisionedTrust
	if err:=canonicalSID(sid);err!=nil {return trust,err}
	k,err:=openProtectedRegistry(captureTrustRegistry,trustSDDL(sid),syscall.KEY_QUERY_VALUE)
	if err!=nil {return trust,err}
	defer syscall.RegCloseKey(k)
	raw,err:=readRegistryBinary(k,"PublicKey",ed25519.PublicKeySize)
	if err!=nil {return trust,err}
	pin,err:=readRegistryBinary(k,"KeyPin",71)
	if err!=nil {return trust,err}
	if !validDigest(string(pin)) || digest(raw)!=string(pin) {return trust,fmt.Errorf("provisioned authority key pin mismatch")}
	trust.key=ed25519.PublicKey(raw)
	trust.pin=string(pin)
	return trust,nil
}

// InspectProvisionedCaptureTrust checks the executing service identity,
// exact trust and state parent ACLs, and key pin, without changing state.
func InspectProvisionedCaptureTrust(expectedSID string) (string,error) {
	if _,err:=ObserveWorkerIdentity(expectedSID);err!=nil {return "",err}
	t,err:=loadProvisionedTrust(expectedSID)
	if err!=nil {return "",err}
	for _,name:=range []string{"Operations","Destinations"} {
		k,err:=openProtectedRegistry(captureStateRegistry+`\`+name,stateSDDL(expectedSID),syscall.KEY_CREATE_SUB_KEY|syscall.KEY_QUERY_VALUE)
		if err!=nil {return "",err}
		if err:=syscall.RegCloseKey(k);err!=nil {return "",err}
	}
	return t.pin,nil
}
