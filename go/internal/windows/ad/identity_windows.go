// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const domainGUIDPresent = 0x01000000

type domainInfo struct {
	Role       uint32
	Flags      uint32
	FlatName   *uint16
	DNSName    *uint16
	ForestName *uint16
	GUID       syscall.GUID
}

type osVersion struct {
	Size, Major, Minor, Build, Platform           uint32
	CSD                                           [128]uint16
	ServicePackMajor, ServicePackMinor, SuiteMask uint16
	ProductType, Reserved                         uint8
}

// DiscoverLocal uses the local Windows domain-role API; it does not change AD.
func DiscoverLocal() (Identity, error) {
	var result Identity
	systemDir, err := systemDirectory()
	if err != nil {
		return result, err
	}
	dll := syscall.NewLazyDLL(filepath.Join(systemDir, "netapi32.dll"))
	get := dll.NewProc("DsRoleGetPrimaryDomainInformation")
	free := dll.NewProc("DsRoleFreeMemory")
	if err := get.Find(); err != nil {
		return result, err
	}
	if err := free.Find(); err != nil {
		return result, err
	}
	var info *domainInfo
	status, _, _ := get.Call(0, 1, uintptr(unsafe.Pointer(&info)))
	if status != 0 {
		return result, fmt.Errorf("DsRoleGetPrimaryDomainInformation: %w", syscall.Errno(status))
	}
	if info == nil {
		return result, fmt.Errorf("domain role returned null information")
	}
	defer free.Call(uintptr(unsafe.Pointer(info)))
	role, err := machineRole(info.Role)
	if err != nil {
		return result, err
	}
	dns, err := nativeName(info.DNSName)
	if err != nil {
		return result, fmt.Errorf("domain DNS name: %w", err)
	}
	forest, err := nativeName(info.ForestName)
	if err != nil {
		return result, fmt.Errorf("forest DNS name: %w", err)
	}
	host, err := os.Hostname()
	if err != nil {
		return result, err
	}
	var version osVersion
	version.Size = uint32(unsafe.Sizeof(version))
	rtl := syscall.NewLazyDLL(filepath.Join(systemDir, "ntdll.dll")).NewProc("RtlGetVersion")
	if err := rtl.Find(); err != nil {
		return result, err
	}
	rc, _, _ := rtl.Call(uintptr(unsafe.Pointer(&version)))
	runtime.KeepAlive(&version)
	if uint32(rc) != 0 {
		return result, fmt.Errorf("RtlGetVersion NTSTATUS 0x%08x", uint32(rc))
	}
	result = Identity{ObservedUTC: time.Now().UTC(), Hostname: host, MachineRole: role, DomainDNS: dns, ForestDNS: forest, OSBuild: version.Build, OSProductType: version.ProductType, TopologyState: "not_observed", RecoveryState: "not_performed"}
	if info.Flags&domainGUIDPresent != 0 && info.GUID != (syscall.GUID{}) {
		g := info.GUID
		result.DomainGUID = fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", g.Data1, g.Data2, g.Data3, g.Data4[:2], g.Data4[2:])
	}
	if err := validateIdentity(result); err != nil {
		return Identity{}, err
	}
	return result, nil
}

// The OS provides NUL-terminated UTF-16 names; reject missing termination
// within the DNS-name bound rather than scanning an unbounded native string.
func nativeName(p *uint16) (string, error) {
	if p == nil {
		return "", nil
	}
	chars := make([]uint16, 0, 256)
	for n := 0; n < 256; n++ {
		c := *(*uint16)(unsafe.Add(unsafe.Pointer(p), n*2))
		if c == 0 {
			return syscall.UTF16ToString(chars), nil
		}
		chars = append(chars, c)
	}
	return "", fmt.Errorf("native name exceeds DNS bound")
}

// kernel32 is a Windows KnownDLL. Resolve the actual system directory rather
// than using PATH, the current directory, or environment-provided paths.
func systemDirectory() (string, error) {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")
	if err := proc.Find(); err != nil {
		return "", err
	}
	buf := make([]uint16, 32768)
	n, _, callErr := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	runtime.KeepAlive(buf)
	if n == 0 {
		return "", fmt.Errorf("GetSystemDirectoryW: %w", callErr)
	}
	if n >= uintptr(len(buf)) || buf[n] != 0 {
		return "", fmt.Errorf("invalid system directory length")
	}
	dir := syscall.UTF16ToString(buf[:n])
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("system directory is not absolute")
	}
	return dir, nil
}
