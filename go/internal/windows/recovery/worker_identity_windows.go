// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// WorkerIdentity records execution identity, not operation authorization.
type WorkerIdentity struct {
	SID string `json:"sid"`
	Account string `json:"account"`
	ServiceTokenGroup bool `json:"service_token_group"`
	BackupPrivilegePresent bool `json:"backup_privilege_present"`
	AuthorizationState string `json:"authorization_state"`
}

type tokenGroupHeader struct {
	Count uint32
	First syscall.SIDAndAttributes
}

type tokenPrivilege struct {
	Low uint32
	High int32
	Attributes uint32
}

func tokenBuffer(t syscall.Token, kind uint32) ([]byte,error) {
	var n uint32
	err := syscall.GetTokenInformation(t,kind,nil,0,&n)
	if err != syscall.ERROR_INSUFFICIENT_BUFFER || n == 0 || n > 1<<20 {
		return nil,fmt.Errorf("token information size: %v (%d)",err,n)
	}
	b := make([]byte,n)
	if err := syscall.GetTokenInformation(t,kind,&b[0],uint32(len(b)),&n); err != nil { return nil,err }
	if n == 0 || n > uint32(len(b)) { return nil,fmt.Errorf("invalid token information length") }
	return b[:n],nil
}

func hasServiceGroup(t syscall.Token) (bool,error) {
	b,err := tokenBuffer(t,syscall.TokenGroups)
	if err != nil { return false,err }
	offset := unsafe.Offsetof(tokenGroupHeader{}.First)
	size := unsafe.Sizeof(syscall.SIDAndAttributes{})
	if uintptr(len(b)) < offset { return false,fmt.Errorf("short token groups") }
	count := *(*uint32)(unsafe.Pointer(&b[0]))
	if uintptr(count) > (uintptr(len(b))-offset)/size { return false,fmt.Errorf("invalid token group count") }
	for i:=uint32(0); i<count; i++ {
		g := (*syscall.SIDAndAttributes)(unsafe.Pointer(&b[offset+uintptr(i)*size]))
		if g.Sid == nil { return false,fmt.Errorf("null group SID") }
		base,ptr := uintptr(unsafe.Pointer(&b[0])),uintptr(unsafe.Pointer(g.Sid))
		if ptr < base || ptr-base > uintptr(len(b))-8 { return false,fmt.Errorf("group SID outside token buffer") }
		n := g.Sid.Len()
		if n < 8 || n > 68 || uintptr(n) > uintptr(len(b))-(ptr-base) { return false,fmt.Errorf("invalid group SID length") }
		name,err := g.Sid.String()
		if err != nil { return false,err }
		if name == "S-1-5-6" && g.Attributes&4 != 0 && g.Attributes&16 == 0 { runtime.KeepAlive(b); return true,nil }
	}
	runtime.KeepAlive(b)
	return false,nil
}

func backupPrivilege(t syscall.Token) (bool,error) {
	name,err := syscall.UTF16PtrFromString("SeBackupPrivilege")
	if err != nil { return false,err }
	var luid struct { Low uint32; High int32 }
	proc := syscall.NewLazyDLL("advapi32.dll").NewProc("LookupPrivilegeValueW")
	if err := proc.Find(); err != nil { return false,err }
	rc,_,e := proc.Call(0,uintptr(unsafe.Pointer(name)),uintptr(unsafe.Pointer(&luid)))
	runtime.KeepAlive(name)
	if rc == 0 { return false,fmt.Errorf("LookupPrivilegeValueW: %w",e) }
	b,err := tokenBuffer(t,syscall.TokenPrivileges)
	if err != nil { return false,err }
	if len(b) < 4 { return false,fmt.Errorf("short token privileges") }
	count := *(*uint32)(unsafe.Pointer(&b[0]))
	size := unsafe.Sizeof(tokenPrivilege{})
	if uintptr(count) > (uintptr(len(b))-4)/size { return false,fmt.Errorf("invalid token privilege count") }
	for i:=uint32(0); i<count; i++ {
		p := (*tokenPrivilege)(unsafe.Pointer(&b[4+uintptr(i)*size]))
		if p.Low == luid.Low && p.High == luid.High && p.Attributes&4 == 0 { return true,nil }
	}
	return false,nil
}

// ObserveWorkerIdentity refuses mismatched, interactive and non-gMSA tokens.
func ObserveWorkerIdentity(expectedSID string) (WorkerIdentity,error) {
	var i WorkerIdentity
	if expectedSID == "" { return i,fmt.Errorf("expected worker SID required") }
	t,err := syscall.OpenCurrentProcessToken()
	if err != nil { return i,err }
	defer t.Close()
	u,err := t.GetTokenUser()
	if err != nil { return i,err }
	i.SID,err = u.User.Sid.String()
	if err != nil { return i,err }
	if i.SID != expectedSID { return i,fmt.Errorf("worker token SID does not match configured SID") }
	i.ServiceTokenGroup,err = hasServiceGroup(t)
	if err != nil { return i,err }
	if !i.ServiceTokenGroup { return i,fmt.Errorf("worker token lacks enabled SERVICE group") }
	i.Account,err = ad.VerifyGroupManagedAccount(i.SID)
	if err != nil { return i,err }
	i.BackupPrivilegePresent,err = backupPrivilege(t)
	if err != nil { return i,err }
	if !i.BackupPrivilegePresent { return i,fmt.Errorf("worker token lacks SeBackupPrivilege") }
	i.AuthorizationState = "not_established"
	return i,nil
}
