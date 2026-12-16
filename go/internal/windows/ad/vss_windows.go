// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

// Only the native metadata-discovery interface slots are used here. The
// Windows SDK vsbackup.h and vss.h define their ordering after IUnknown.
const (
	vssRelease = 2
	vssInitializeForBackup = 5
	vssGatherWriterMetadata = 9
	vssGetWriterMetadataCount = 10
	vssGetWriterMetadata = 11
	vssFreeWriterMetadata = 12
	vssAsyncCancel = 3
	vssAsyncWait = 4
	vssAsyncQueryStatus = 5
	vssMetadataGetIdentity = 3
	vssMetadataGetFileCounts = 4
	vssMetadataGetBackupSchema = 10
	vssAsyncFinished = 0x0004230a
	vssAsyncPending = 0x00042309
	vssWriterLimit = 1024
)

type vssInterface struct {
	// The first native field is the vtable pointer. Read only defined slots.
	vtable *[18]uintptr
}

// VSSWriterObservation reports metadata, not writer health or backup coverage.
type VSSWriterObservation struct {
	WriterID string `json:"writer_id"`
	InstanceID string `json:"instance_id"`
	Name string `json:"name"`
	Usage uint32 `json:"usage"`
	Source uint32 `json:"source"`
	IncludeFileCount uint32 `json:"include_file_count"`
	ExcludeFileCount uint32 `json:"exclude_file_count"`
	ComponentCount uint32 `json:"component_count"`
	BackupSchema uint32 `json:"backup_schema"`
	Details *VSSWriterDetails `json:"details,omitempty"`
}

// VSSInventory separates metadata discovery from actual capture and recovery.
type VSSInventory struct {
	ObservedUTC time.Time `json:"observed_utc"`
	Host Identity `json:"host"`
	Writers []VSSWriterObservation `json:"writers"`
	State string `json:"state"`
	CaptureState string `json:"capture_state"`
	RecoveryState string `json:"recovery_state"`
}

func vssOK(operation string, hr uintptr) error {
	if int32(hr) < 0 {
		return fmt.Errorf("%s HRESULT 0x%08x", operation, uint32(hr))
	}
	return nil
}

func vssFinished(status uint32) error {
	if status != vssAsyncFinished {
		return fmt.Errorf("VSS metadata operation not completed: HRESULT 0x%08x", status)
	}
	return nil
}

func vssGUID(g syscall.GUID) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", g.Data1, g.Data2, g.Data3, g.Data4[:2], g.Data4[2:])
}

func (v *vssInterface) release() {
	syscall.SyscallN(v.vtable[vssRelease], uintptr(unsafe.Pointer(v)))
}

// DiscoverVSSWriters is a one-shot metadata-only requester. It must run in
// the dedicated CLI process, not a shared service with existing COM security.
// No AddComponent, PrepareForBackup, snapshot, freeze, or restore calls occur.
// https://learn.microsoft.com/windows/win32/vss/overview-of-backup-initialization
func DiscoverVSSWriters() (VSSInventory, error) {
	return discoverVSS(false, nil)
}

// DiscoverVSSComponents observes writer-declared metadata, not captured files.
func DiscoverVSSComponents() (VSSInventory, error) {
	return discoverVSS(true, nil)
}

func discoverVSS(detailed bool, review func(VSSInventory, *vssInterface) error) (result VSSInventory, err error) {
	host, err := DiscoverLocal()
	if err != nil {
		return result, err
	}
	dir, err := systemDirectory()
	if err != nil {
		return result, err
	}
	ole := syscall.NewLazyDLL(filepath.Join(dir, "ole32.dll"))
	automation := syscall.NewLazyDLL(filepath.Join(dir, "oleaut32.dll"))
	vss := syscall.NewLazyDLL(filepath.Join(dir, "vssapi.dll"))
	init := ole.NewProc("CoInitializeEx")
	uninit := ole.NewProc("CoUninitialize")
	security := ole.NewProc("CoInitializeSecurity")
	create := vss.NewProc("CreateVssBackupComponentsInternal")
	length := automation.NewProc("SysStringLen")
	free := automation.NewProc("SysFreeString")
	for _, proc := range []*syscall.LazyProc{init, uninit, security, create, length, free} {
		if err := proc.Find(); err != nil {
			return result, err
		}
	}

	// COM apartments are thread-local; every native interface is released
	// before CoUninitialize and before the Go thread can be reused.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hr, _, _ := init.Call(0, 0) // COINIT_MULTITHREADED
	if err := vssOK("CoInitializeEx", hr); err != nil {
		return result, err
	}
	defer uninit.Call()

	// Microsoft requester security guidance for local VSS: packet privacy,
	// identify impersonation, no cloaking. VSS secures its own callbacks.
	// https://learn.microsoft.com/windows/win32/vss/security-considerations-for-requestors
	hr, _, _ = security.Call(0, ^uintptr(0), 0, 0, 6, 2, 0, 0, 0)
	if err := vssOK("CoInitializeSecurity", hr); err != nil {
		return result, err
	}
	var backup *vssInterface
	hr, _, _ = create.Call(uintptr(unsafe.Pointer(&backup)))
	if err := vssOK("CreateVssBackupComponents", hr); err != nil {
		return result, err
	}
	if backup == nil || backup.vtable == nil {
		return result, fmt.Errorf("VSS returned a null backup interface")
	}
	defer backup.release()
	hr, _, _ = syscall.SyscallN(backup.vtable[vssInitializeForBackup], uintptr(unsafe.Pointer(backup)), 0)
	if err := vssOK("InitializeForBackup", hr); err != nil {
		return result, err
	}
	var async *vssInterface
	hr, _, _ = syscall.SyscallN(backup.vtable[vssGatherWriterMetadata], uintptr(unsafe.Pointer(backup)), uintptr(unsafe.Pointer(&async)))
	if err := vssOK("GatherWriterMetadata", hr); err != nil {
		return result, err
	}
	if async == nil || async.vtable == nil {
		return result, fmt.Errorf("VSS returned a null async interface")
	}
	defer async.release()
	hr, _, _ = syscall.SyscallN(async.vtable[vssAsyncWait], uintptr(unsafe.Pointer(async)), 120000)
	if err := vssOK("IVssAsync.Wait", hr); err != nil {
		return result, err
	}
	var status uint32
	hr, _, _ = syscall.SyscallN(async.vtable[vssAsyncQueryStatus], uintptr(unsafe.Pointer(async)), uintptr(unsafe.Pointer(&status)), 0)
	if err := vssOK("IVssAsync.QueryStatus", hr); err != nil {
		return result, err
	}
	if status == vssAsyncPending {
		cancel, _, _ := syscall.SyscallN(async.vtable[vssAsyncCancel], uintptr(unsafe.Pointer(async)))
		return result, errors.Join(vssFinished(status), vssOK("IVssAsync.Cancel", cancel))
	}
	if err := vssFinished(status); err != nil {
		return result, err
	}
	defer func() {
		rc, _, _ := syscall.SyscallN(backup.vtable[vssFreeWriterMetadata], uintptr(unsafe.Pointer(backup)))
		if e := vssOK("FreeWriterMetadata", rc); e != nil {
			err = errors.Join(err, e)
		}
	}()

	var count uint32
	hr, _, _ = syscall.SyscallN(backup.vtable[vssGetWriterMetadataCount], uintptr(unsafe.Pointer(backup)), uintptr(unsafe.Pointer(&count)))
	if err := vssOK("GetWriterMetadataCount", hr); err != nil {
		return result, err
	}
	if count == 0 || count > vssWriterLimit {
		return result, fmt.Errorf("unexpected VSS writer count %d", count)
	}
	writers := make([]VSSWriterObservation, 0, count)
	seen := make(map[string]bool)
	budget := vssMetadataBudget{entries: 65536, units: 8 * 1024 * 1024}
	for i := uint32(0); i < count; i++ {
		w, err := readVSSWriter(backup, i, length, free, detailed, &budget)
		if err != nil {
			return result, fmt.Errorf("writer index %d: %w", i, err)
		}
		if seen[w.InstanceID] {
			return result, fmt.Errorf("duplicate VSS writer instance %s", w.InstanceID)
		}
		seen[w.InstanceID] = true
		writers = append(writers, w)
	}
	result = VSSInventory{
		ObservedUTC: time.Now().UTC(),
		Host: host,
		Writers: writers,
		State: "writer_metadata_observed_coverage_unverified",
		CaptureState: "not_performed",
		RecoveryState: "not_performed",
	}
	// Optional volume capability review stays within this initialized COM
	// requester, before the deferred metadata and interface release.
	if review != nil {
		if err := review(result, backup); err != nil {
			return result, err
		}
	}
	return result, nil
}

func readVSSWriter(backup *vssInterface, index uint32, length, free *syscall.LazyProc, detailed bool, budget *vssMetadataBudget) (VSSWriterObservation, error) {
	var w VSSWriterObservation
	var instance, reportedInstance, writer syscall.GUID
	var metadata *vssInterface
	hr, _, _ := syscall.SyscallN(backup.vtable[vssGetWriterMetadata], uintptr(unsafe.Pointer(backup)), uintptr(index), uintptr(unsafe.Pointer(&instance)), uintptr(unsafe.Pointer(&metadata)))
	if err := vssOK("GetWriterMetadata", hr); err != nil {
		return w, err
	}
	if metadata == nil || metadata.vtable == nil {
		return w, fmt.Errorf("null writer metadata interface")
	}
	defer metadata.release()
	var name *uint16
	hr, _, _ = syscall.SyscallN(metadata.vtable[vssMetadataGetIdentity], uintptr(unsafe.Pointer(metadata)), uintptr(unsafe.Pointer(&reportedInstance)), uintptr(unsafe.Pointer(&writer)), uintptr(unsafe.Pointer(&name)), uintptr(unsafe.Pointer(&w.Usage)), uintptr(unsafe.Pointer(&w.Source)))
	if name != nil {
		defer free.Call(uintptr(unsafe.Pointer(name)))
	}
	if err := vssOK("GetIdentity", hr); err != nil {
		return w, err
	}
	if instance == (syscall.GUID{}) || writer == (syscall.GUID{}) || instance != reportedInstance || name == nil {
		return w, fmt.Errorf("invalid writer identity")
	}
	n, _, _ := length.Call(uintptr(unsafe.Pointer(name)))
	if n == 0 || n > 4096 {
		return w, fmt.Errorf("invalid writer name length %d", n)
	}
	units := unsafe.Slice(name, int(n))
	for _, unit := range units {
		if unit == 0 {
			return w, fmt.Errorf("embedded NUL in writer name")
		}
	}
	w.Name = string(utf16.Decode(units))
	w.WriterID = vssGUID(writer)
	w.InstanceID = vssGUID(instance)
	hr, _, _ = syscall.SyscallN(metadata.vtable[vssMetadataGetFileCounts], uintptr(unsafe.Pointer(metadata)), uintptr(unsafe.Pointer(&w.IncludeFileCount)), uintptr(unsafe.Pointer(&w.ExcludeFileCount)), uintptr(unsafe.Pointer(&w.ComponentCount)))
	if err := vssOK("GetFileCounts", hr); err != nil {
		return w, err
	}
	hr, _, _ = syscall.SyscallN(metadata.vtable[vssMetadataGetBackupSchema], uintptr(unsafe.Pointer(metadata)), uintptr(unsafe.Pointer(&w.BackupSchema)))
	if err := vssOK("GetBackupSchema", hr); err != nil {
		return w, err
	}
	if detailed {
		d, err := readVSSDetails(metadata, w, length, free, budget)
		if err != nil {
			return w, err
		}
		w.Details = &d
	}
	return w, nil
}
