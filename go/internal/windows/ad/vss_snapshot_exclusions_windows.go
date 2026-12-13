// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"syscall"
	"unsafe"
)

// Windows SDK vsbackup.h: IVssExamineWriterMetadataEx2 extends the base
// interface (slots 3..13), Ex.GetIdentityEx (14), GetVersion (15),
// GetExcludeFromSnapshotCount (16) and GetExcludeFromSnapshotFile (17).
// https://learn.microsoft.com/windows/win32/api/vsbackup/nl-vsbackup-ivssexaminewritermetadataex2
const (
	vssQueryInterface = 0
	vssSnapshotExcludeCount = 16
	vssSnapshotExcludeFile = 17
	vssNoInterface = 0x80004002
)

// IID_IVssExamineWriterMetadataEx2 from the SDK, not a writer class ID.
var vssMetadataEx2IID = syscall.GUID{
	Data1: 0xce115780, Data2: 0xa611, Data3: 0x431b,
	Data4: [8]byte{0xb5, 0x7f, 0xc3, 0x83, 0x03, 0xab, 0x6a, 0xee},
}

func vssEx2State(hr uintptr) (string, error) {
	if uint32(hr) == vssNoInterface {
		return "extended_interface_unavailable", nil
	}
	if uint32(hr) != 0 {
		return "", fmt.Errorf("QueryInterface IVssExamineWriterMetadataEx2 HRESULT 0x%08x", uint32(hr))
	}
	return "extended_interface_observed", nil
}

func readVSSSnapshotExclusions(metadata *vssInterface, length, free *syscall.LazyProc, budget *vssMetadataBudget) ([]VSSFileSet, string, error) {
	var extended *vssInterface
	hr, _, _ := syscall.SyscallN(metadata.vtable[vssQueryInterface],
		uintptr(unsafe.Pointer(metadata)), uintptr(unsafe.Pointer(&vssMetadataEx2IID)),
		uintptr(unsafe.Pointer(&extended)))
	state, err := vssEx2State(hr)
	if err != nil {
		return nil, "", err
	}
	if state == "extended_interface_unavailable" {
		if extended != nil {
			return nil, "", fmt.Errorf("unexpected interface on E_NOINTERFACE")
		}
		return nil, state, nil
	}
	if extended == nil || extended.vtable == nil {
		return nil, "", fmt.Errorf("null extended writer metadata interface")
	}
	defer extended.release()
	var count uint32
	hr, _, _ = syscall.SyscallN(extended.vtable[vssSnapshotExcludeCount], uintptr(unsafe.Pointer(extended)), uintptr(unsafe.Pointer(&count)))
	if err := vssOK("GetExcludeFromSnapshotCount", hr); err != nil {
		return nil, "", err
	}
	sets, err := readVSSFileSets(extended, vssSnapshotExcludeFile, count, "snapshot_exclude", length, free, budget)
	if err != nil {
		return nil, "", err
	}
	return sets, "snapshot_exclusions_observed", nil
}
