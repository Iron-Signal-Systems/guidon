// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"runtime"
	"syscall"
	"testing"
	"unsafe"
)

func TestTrustProfileSID(t *testing.T) {
	sid:="S-1-5-21-1-2-3-1001"
	if err:=canonicalSID(sid);err!=nil {t.Fatal(err)}
	if err:=canonicalSID(sid+")(A;;KA;;;WD)");err==nil {t.Fatal("accepted SDDL injection")}
	if trustSDDL(sid)!="O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;"+sid+")" {t.Fatal("unexpected trust profile")}
}

func TestNativeStateACLNormalization(t *testing.T) {
	sid:="S-1-5-21-1-2-3-1001"
	actual:="O:BAD:P(A;CIIO;RC;;;OW)(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CIIO;CCDCLCSWRPRC;;;"+sid+")(A;;CCLCSWRC;;;"+sid+")"
	normalize:=func(s string) string {
		p,err:=syscall.UTF16PtrFromString(s)
		if err!=nil {t.Fatal(err)}
		var d uintptr
		rc,_,e:=registryAPI.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(uintptr(unsafe.Pointer(p)),1,uintptr(unsafe.Pointer(&d)),0)
		runtime.KeepAlive(p)
		if rc==0 || d==0 {t.Fatalf("convert: %v",e)}
		defer kernel.NewProc("LocalFree").Call(d)
		n,err:=descriptorString(d)
		if err!=nil {t.Fatal(err)}
		return n
	}
	if !sameProtectedAllowDACL(normalize(actual),normalize(stateSDDL(sid))) {t.Fatal("native DC16 reordered state ACL rejected")}
}
