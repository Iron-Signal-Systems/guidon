// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// savedVSSBSTR owns the in-process native copy of one authenticated saved
// VSS document. It is never a durable or shared plaintext artifact.
type savedVSSBSTR struct {
	ptr   *uint16
	units int
	free  *syscall.LazyProc
}

// allocateSavedVSSBSTR uses the documented BSTR* output parameter of
// SysReAllocStringLen, with a non-null address of a fresh nil BSTR.
// This avoids reconstructing a pointer from a returned uintptr. The
// input slice must remain live for the native copy. The native length
// is checked before exposing the allocation to the VSS metadata reader.
// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-sysreallocstringlen
// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-sysstringlen
func allocateSavedVSSBSTR(units []uint16, reallocate, length, free *syscall.LazyProc) (*savedVSSBSTR, error) {
	if len(units) == 0 || len(units) > adVSSMaxXMLUnits || reallocate == nil || length == nil || free == nil {
		return nil, fmt.Errorf("invalid saved VSS BSTR allocation request")
	}
	var ptr *uint16
	ok, _, _ := reallocate.Call(uintptr(unsafe.Pointer(&ptr)), uintptr(unsafe.Pointer(&units[0])), uintptr(len(units)))
	runtime.KeepAlive(units)
	if ptr == nil {
		return nil, fmt.Errorf("saved VSS BSTR allocation failed (result %d)", uint32(ok))
	}

	n, _, _ := length.Call(uintptr(unsafe.Pointer(ptr)))
	owned := &savedVSSBSTR{ptr: ptr, free: free}
	// If the allocator returns an unexpected length, never construct a
	// slice beyond our reviewed document bound. Free the native BSTR and
	// fail closed; a bounded returned length can still be wiped first.
	if n <= adVSSMaxXMLUnits {
		owned.units = int(n)
	}
	if uint32(ok) == 0 || n != uintptr(len(units)) {
		owned.release()
		return nil, fmt.Errorf("saved VSS BSTR allocation or length mismatch (result %d, units %d)", uint32(ok), n)
	}
	return owned, nil
}

// wipe clears the native payload without altering the BSTR length prefix.
// Separate from release so the native test can inspect the live allocation
// before it is freed. Never inspect native memory after release.
func (b *savedVSSBSTR) wipe() {
	if b.ptr != nil && b.units > 0 {
		clear(unsafe.Slice(b.ptr, b.units))
	}
}

// release wipes the bounded native payload and frees it exactly once.
// COM metadata objects that receive this BSTR must be released first.
// https://learn.microsoft.com/windows/win32/api/oleauto/nf-oleauto-sysfreestring
func (b *savedVSSBSTR) release() {
	if b.ptr == nil {
		return
	}
	b.wipe()
	b.free.Call(uintptr(unsafe.Pointer(b.ptr)))
	b.ptr = nil
	b.units = 0
}
