// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"unsafe"
)

// TestADNativeSavedVSSBSTR exercises OleAut32 directly using synthetic
// UTF-16. No VSS events, source files, services or account rights are used.
func TestADNativeSavedVSSBSTR(t *testing.T) {
	dir, err := systemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	automation := syscall.NewLazyDLL(filepath.Join(dir, "oleaut32.dll"))
	reallocate := automation.NewProc("SysReAllocStringLen")
	length := automation.NewProc("SysStringLen")
	free := automation.NewProc("SysFreeString")
	for _, proc := range []*syscall.LazyProc{reallocate, length, free} {
		if err := proc.Find(); err != nil {
			t.Fatal(err)
		}
	}
	for _, units := range [][]uint16{nil, make([]uint16, adVSSMaxXMLUnits+1)} {
		if b, err := allocateSavedVSSBSTR(units, reallocate, length, free); err == nil || b != nil {
			if b != nil {
				b.release()
			}
			t.Fatal("invalid BSTR length accepted")
		}
	}
	// Embedded NUL proves length-based copying rather than C-string
	// truncation. The surrogate pair tests exact UTF-16 code units.
	units := []uint16{'A', 0, 'B', 0xd83d, 0xde00}
	b, err := allocateSavedVSSBSTR(units, reallocate, length, free)
	if err != nil {
		t.Fatal(err)
	}
	defer b.release()
	if b.ptr == nil || b.units != len(units) {
		t.Fatal("typed BSTR identity or length mismatch")
	}
	live := unsafe.Slice(b.ptr, b.units)
	if !slices.Equal(live, units) {
		t.Fatal("native BSTR code units changed")
	}
	b.wipe()
	for _, u := range live {
		if u != 0 {
			t.Fatal("native BSTR payload not zeroed")
		}
	}
	n, _, _ := length.Call(uintptr(unsafe.Pointer(b.ptr)))
	if n != uintptr(len(units)) {
		t.Fatal("wipe altered BSTR length prefix")
	}
	if units[0] != 'A' || units[2] != 'B' {
		t.Fatal("native wipe altered caller-owned input")
	}
	// Drop the borrowed view before freeing; do not read released memory.
	live = nil
	b.release()
	b.release()
	if b.ptr != nil || b.units != 0 {
		t.Fatal("released BSTR retained ownership")
	}
	t.Log("SAVED_VSS_BSTR_FIXTURE_PASS typed_pointer=true exact_utf16=true zeroed_before_release=true")
}
