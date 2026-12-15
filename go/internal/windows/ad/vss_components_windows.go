// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"errors"
	"fmt"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// Windows SDK vsbackup.h and vswriter.h, including IUnknown slots 0..2.
// https://learn.microsoft.com/windows/win32/api/vsbackup/nl-vsbackup-ivsswmcomponent
// https://learn.microsoft.com/windows/win32/api/vsbackup/ns-vsbackup-vss_componentinfo
// https://learn.microsoft.com/windows/win32/api/vswriter/nl-vswriter-ivsswmfiledesc
const (
	vssMetadataInclude = 5
	vssMetadataExclude = 6
	vssMetadataComponent = 7
	vssMetadataRestore = 8
	vssMetadataMapping = 9
	vssComponentInfo = 3
	vssComponentFree = 4
	vssComponentFile = 5
	vssComponentDatabase = 6
	vssComponentLog = 7
	vssComponentDependency = 8
	vssFilePath = 3
	vssFileSpec = 4
	vssFileRecursive = 5
	vssFileAlternate = 6
	vssFileMask = 7
	vssDependencyWriter = 3
	vssDependencyPath = 4
	vssDependencyName = 5
)

// nativeVSSComponentInfo matches VSS_COMPONENTINFO; C++ bool is one byte.
// The Go layout is checked before interpreting any native pointer.
type nativeVSSComponentInfo struct {
	Type uint32
	LogicalPath *uint16
	Name *uint16
	Caption *uint16
	Icon *byte
	IconBytes uint32
	RestoreMetadata uint8
	NotifyComplete uint8
	Selectable uint8
	SelectableRestore uint8
	Flags uint32
	Files uint32
	Databases uint32
	Logs uint32
	Dependencies uint32
}

// VSSFileSet is a declaration, not an expanded or verified filesystem path.
type VSSFileSet struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
	Filespec string `json:"filespec"`
	Recursive bool `json:"recursive"`
	AlternateLocation string `json:"alternate_location,omitempty"`
	BackupTypeMask *uint32 `json:"backup_type_mask,omitempty"`
}

// VSSDependency identifies a declared dependency without resolving it.
type VSSDependency struct {
	WriterID string `json:"writer_id"`
	LogicalPath string `json:"logical_path"`
	ComponentName string `json:"component_name"`
}

// VSSComponentObservation preserves component hierarchy and selectability.
type VSSComponentObservation struct {
	Type uint32 `json:"type"`
	LogicalPath string `json:"logical_path"`
	Name string `json:"name"`
	Selectable bool `json:"selectable"`
	SelectableForRestore bool `json:"selectable_for_restore"`
	PrivateRestoreMetadata bool `json:"private_restore_metadata"`
	NotifyOnBackupComplete bool `json:"notify_on_backup_complete"`
	Flags uint32 `json:"flags"`
	FileSets []VSSFileSet `json:"file_sets"`
	Dependencies []VSSDependency `json:"dependencies"`
}

// VSSWriterDetails reports base and available extended metadata.
type VSSWriterDetails struct {
	RestoreMethod uint32 `json:"restore_method"`
	RestoreService string `json:"restore_service,omitempty"`
	UserProcedurePresent bool `json:"user_procedure_present"`
	WriterRestore uint32 `json:"writer_restore"`
	RebootRequired bool `json:"reboot_required"`
	IncludeFileSets []VSSFileSet `json:"include_file_sets"`
	ExcludeFileSets []VSSFileSet `json:"exclude_file_sets"`
	AlternateMappings []VSSFileSet `json:"alternate_mappings"`
	Components []VSSComponentObservation `json:"components"`
	SnapshotExclusionsState string `json:"snapshot_exclusions_state"`
	SnapshotExclusions []VSSFileSet `json:"snapshot_exclusions"`
	DependencyResolutionState string `json:"dependency_resolution_state"`
}

// Bounds are shared across the entire requester, not reset per writer.
type vssMetadataBudget struct {
	entries uint32
	units uint32
}

func (b *vssMetadataBudget) takeEntries(n uint32) error {
	if n > b.entries {
		return fmt.Errorf("VSS metadata entry budget exhausted")
	}
	b.entries -= n
	return nil
}

func (b *vssMetadataBudget) takeUnits(n uint32) error {
	if n > 32768 || n > b.units {
		return fmt.Errorf("VSS metadata string budget exhausted")
	}
	b.units -= n
	return nil
}

func validateVSSComponentLayout() error {
	var i nativeVSSComponentInfo
	// This initial native implementation is intentionally amd64 only.
	if unsafe.Sizeof(uintptr(0)) != 8 || unsafe.Sizeof(i) != 72 ||
		unsafe.Offsetof(i.LogicalPath) != 8 || unsafe.Offsetof(i.IconBytes) != 40 ||
		unsafe.Offsetof(i.RestoreMetadata) != 44 || unsafe.Offsetof(i.Flags) != 48 ||
		unsafe.Offsetof(i.Dependencies) != 64 {
		return fmt.Errorf("unsupported VSS_COMPONENTINFO ABI")
	}
	return nil
}

func vssBool(v uint8) (bool, error) {
	if v > 1 {
		return false, fmt.Errorf("invalid native VSS bool %d", v)
	}
	return v == 1, nil
}

// BSTRs owned by the component-info allocation must not be individually freed.
func readVSSBSTR(p *uint16, length *syscall.LazyProc, budget *vssMetadataBudget, required bool) (string, error) {
	if p == nil {
		if required {
			return "", fmt.Errorf("required VSS string is null")
		}
		return "", nil
	}
	n, _, _ := length.Call(uintptr(unsafe.Pointer(p)))
	if n > 32768 {
		return "", fmt.Errorf("VSS string exceeds native length limit")
	}
	if err := budget.takeUnits(uint32(n)); err != nil {
		return "", err
	}
	if n == 0 && required {
		return "", fmt.Errorf("required VSS string is empty")
	}
	units := unsafe.Slice(p, int(n))
	for _, unit := range units {
		if unit == 0 {
			return "", fmt.Errorf("embedded NUL in VSS string")
		}
	}
	return string(utf16.Decode(units)), nil
}

func getVSSBSTR(v *vssInterface, slot int, label string, length, free *syscall.LazyProc, budget *vssMetadataBudget, required bool) (string, error) {
	var p *uint16
	hr, _, _ := syscall.SyscallN(v.vtable[slot], uintptr(unsafe.Pointer(v)), uintptr(unsafe.Pointer(&p)))
	if p != nil {
		defer free.Call(uintptr(unsafe.Pointer(p)))
	}
	if err := vssOK(label, hr); err != nil {
		return "", err
	}
	return readVSSBSTR(p, length, budget, required)
}

func readVSSFileSet(parent *vssInterface, slot int, index uint32, kind string, length, free *syscall.LazyProc, budget *vssMetadataBudget) (out VSSFileSet, err error) {
	out.Kind = kind
	var file *vssInterface
	hr, _, _ := syscall.SyscallN(parent.vtable[slot], uintptr(unsafe.Pointer(parent)), uintptr(index), uintptr(unsafe.Pointer(&file)))
	if err := vssOK("get VSS file descriptor", hr); err != nil {
		return out, err
	}
	if file == nil || file.vtable == nil {
		return out, fmt.Errorf("null VSS file descriptor")
	}
	defer file.release()
	out.Path, err = getVSSBSTR(file, vssFilePath, "GetPath", length, free, budget, true)
	if err != nil {
		return out, err
	}
	out.Filespec, err = getVSSBSTR(file, vssFileSpec, "GetFilespec", length, free, budget, true)
	if err != nil {
		return out, err
	}
	var recursive uint8
	hr, _, _ = syscall.SyscallN(file.vtable[vssFileRecursive], uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(&recursive)))
	if err := vssOK("GetRecursive", hr); err != nil {
		return out, err
	}
	out.Recursive, err = vssBool(recursive)
	if err != nil {
		return out, err
	}
	// Alternate locations do not apply to writer-wide exclusions.
	if kind != "exclude" && kind != "snapshot_exclude" {
		out.AlternateLocation, err = getVSSBSTR(file, vssFileAlternate, "GetAlternateLocation", length, free, budget, false)
		if err != nil {
			return out, err
		}
	}
	// A backup-type mask describes backup file sets, not exclusions or
	// restore-only location mappings. Do not manufacture a zero mask.
	if kind != "exclude" && kind != "snapshot_exclude" && kind != "restore_mapping" {
		var mask uint32
		hr, _, _ = syscall.SyscallN(file.vtable[vssFileMask], uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(&mask)))
		if err := vssOK("GetBackupTypeMask", hr); err != nil {
			return out, err
		}
		out.BackupTypeMask = &mask
	}
	return out, nil
}

func readVSSFileSets(parent *vssInterface, slot int, count uint32, kind string, length, free *syscall.LazyProc, budget *vssMetadataBudget) ([]VSSFileSet, error) {
	if err := budget.takeEntries(count); err != nil {
		return nil, err
	}
	out := make([]VSSFileSet, 0, count)
	for n := uint32(0); n < count; n++ {
		entry, err := readVSSFileSet(parent, slot, n, kind, length, free, budget)
		if err != nil {
			return nil, fmt.Errorf("%s descriptor %d: %w", kind, n, err)
		}
		out = append(out, entry)
	}
	return out, nil
}

func readVSSDependency(component *vssInterface, index uint32, length, free *syscall.LazyProc, budget *vssMetadataBudget) (out VSSDependency, err error) {
	var dep *vssInterface
	hr, _, _ := syscall.SyscallN(component.vtable[vssComponentDependency], uintptr(unsafe.Pointer(component)), uintptr(index), uintptr(unsafe.Pointer(&dep)))
	if err := vssOK("GetDependency", hr); err != nil {
		return out, err
	}
	if dep == nil || dep.vtable == nil {
		return out, fmt.Errorf("null VSS dependency")
	}
	defer dep.release()
	var writer syscall.GUID
	hr, _, _ = syscall.SyscallN(dep.vtable[vssDependencyWriter], uintptr(unsafe.Pointer(dep)), uintptr(unsafe.Pointer(&writer)))
	if err := vssOK("GetWriterId", hr); err != nil {
		return out, err
	}
	if writer == (syscall.GUID{}) {
		return out, fmt.Errorf("empty dependency writer ID")
	}
	out.WriterID = vssGUID(writer)
	out.LogicalPath, err = getVSSBSTR(dep, vssDependencyPath, "GetLogicalPath", length, free, budget, false)
	if err != nil {
		return out, err
	}
	out.ComponentName, err = getVSSBSTR(dep, vssDependencyName, "GetComponentName", length, free, budget, true)
	return out, err
}

func readVSSComponent(metadata *vssInterface, index uint32, length, free *syscall.LazyProc, budget *vssMetadataBudget) (out VSSComponentObservation, err error) {
	if err := validateVSSComponentLayout(); err != nil {
		return out, err
	}
	var component *vssInterface
	hr, _, _ := syscall.SyscallN(metadata.vtable[vssMetadataComponent], uintptr(unsafe.Pointer(metadata)), uintptr(index), uintptr(unsafe.Pointer(&component)))
	if err := vssOK("GetComponent", hr); err != nil {
		return out, err
	}
	if component == nil || component.vtable == nil {
		return out, fmt.Errorf("null VSS component")
	}
	defer component.release()
	var info *nativeVSSComponentInfo
	hr, _, _ = syscall.SyscallN(component.vtable[vssComponentInfo], uintptr(unsafe.Pointer(component)), uintptr(unsafe.Pointer(&info)))
	if err := vssOK("GetComponentInfo", hr); err != nil {
		return out, err
	}
	if info == nil {
		return out, fmt.Errorf("null VSS component info")
	}
	defer func() {
		rc, _, _ := syscall.SyscallN(component.vtable[vssComponentFree], uintptr(unsafe.Pointer(component)), uintptr(unsafe.Pointer(info)))
		err = errors.Join(err, vssOK("FreeComponentInfo", rc))
	}()
	if info.Type != 1 && info.Type != 2 {
		return out, fmt.Errorf("unknown VSS component type %d", info.Type)
	}
	out.Type = info.Type
	out.LogicalPath, err = readVSSBSTR(info.LogicalPath, length, budget, false)
	if err != nil {
		return out, err
	}
	out.Name, err = readVSSBSTR(info.Name, length, budget, true)
	if err != nil {
		return out, err
	}
	for _, flag := range []struct {
		native uint8
		target *bool
	}{
		{info.Selectable, &out.Selectable},
		{info.SelectableRestore, &out.SelectableForRestore},
		{info.RestoreMetadata, &out.PrivateRestoreMetadata},
		{info.NotifyComplete, &out.NotifyOnBackupComplete},
	} {
		*flag.target, err = vssBool(flag.native)
		if err != nil {
			return out, err
		}
	}
	out.Flags = info.Flags
	out.FileSets = make([]VSSFileSet, 0)
	for _, group := range []struct {
		slot int
		count uint32
		kind string
	}{
		{vssComponentFile, info.Files, "file"},
		{vssComponentDatabase, info.Databases, "database"},
		{vssComponentLog, info.Logs, "database_log"},
	} {
		sets, err := readVSSFileSets(component, group.slot, group.count, group.kind, length, free, budget)
		if err != nil {
			return out, err
		}
		out.FileSets = append(out.FileSets, sets...)
	}
	if err := budget.takeEntries(info.Dependencies); err != nil {
		return out, err
	}
	out.Dependencies = make([]VSSDependency, 0, info.Dependencies)
	for n := uint32(0); n < info.Dependencies; n++ {
		dep, err := readVSSDependency(component, n, length, free, budget)
		if err != nil {
			return out, fmt.Errorf("dependency %d: %w", n, err)
		}
		out.Dependencies = append(out.Dependencies, dep)
	}
	return out, nil
}

// Read the base restore contract from either live or saved writer metadata.
// No writer events or restore operations are invoked by this getter.
// https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssexaminewritermetadata-getrestoremethod
func readVSSRestoreContract(metadata *vssInterface,length,free *syscall.LazyProc,budget *vssMetadataBudget)(out VSSWriterDetails,mappings uint32,err error){
	var service, procedure *uint16
	var reboot uint8
	hr, _, _ := syscall.SyscallN(metadata.vtable[vssMetadataRestore], uintptr(unsafe.Pointer(metadata)), uintptr(unsafe.Pointer(&out.RestoreMethod)), uintptr(unsafe.Pointer(&service)), uintptr(unsafe.Pointer(&procedure)), uintptr(unsafe.Pointer(&out.WriterRestore)), uintptr(unsafe.Pointer(&reboot)), uintptr(unsafe.Pointer(&mappings)))
	if service != nil {
		defer free.Call(uintptr(unsafe.Pointer(service)))
	}
	if procedure != nil {
		defer free.Call(uintptr(unsafe.Pointer(procedure)))
	}
	if err := vssOK("GetRestoreMethod", hr); err != nil {
		return out,0,err
	}
	out.RestoreService, err = readVSSBSTR(service, length, budget, false)
	if err != nil {
		return out,0,err
	}
	// Never emit or execute a writer-provided restore procedure.
	if procedure != nil {
		n, _, _ := length.Call(uintptr(unsafe.Pointer(procedure)))
		out.UserProcedurePresent = n != 0
	}
	out.RebootRequired, err = vssBool(reboot)
	if err != nil {
		return out,0,err
	}
	return out,mappings,nil
}

func readVSSDetails(metadata *vssInterface, writer VSSWriterObservation, length, free *syscall.LazyProc, budget *vssMetadataBudget) (out VSSWriterDetails, err error) {
	out.SnapshotExclusionsState = "not_observed"
	out.DependencyResolutionState = "not_performed"
	base,mappings,err:=readVSSRestoreContract(metadata,length,free,budget)
	if err!=nil{return out,err}
	out.RestoreMethod=base.RestoreMethod
	out.RestoreService=base.RestoreService
	out.UserProcedurePresent=base.UserProcedurePresent
	out.WriterRestore=base.WriterRestore
	out.RebootRequired=base.RebootRequired
	out.IncludeFileSets, err = readVSSFileSets(metadata, vssMetadataInclude, writer.IncludeFileCount, "include", length, free, budget)
	if err != nil {
		return out, err
	}
	out.ExcludeFileSets, err = readVSSFileSets(metadata, vssMetadataExclude, writer.ExcludeFileCount, "exclude", length, free, budget)
	if err != nil {
		return out, err
	}
	out.AlternateMappings, err = readVSSFileSets(metadata, vssMetadataMapping, mappings, "restore_mapping", length, free, budget)
	if err != nil {
		return out, err
	}
	if err := budget.takeEntries(writer.ComponentCount); err != nil {
		return out, err
	}
	out.Components = make([]VSSComponentObservation, 0, writer.ComponentCount)
	for n := uint32(0); n < writer.ComponentCount; n++ {
		c, err := readVSSComponent(metadata, n, length, free, budget)
		if err != nil {
			return out, fmt.Errorf("component %d: %w", n, err)
		}
		out.Components = append(out.Components, c)
	}
	out.SnapshotExclusions, out.SnapshotExclusionsState, err = readVSSSnapshotExclusions(metadata, length, free, budget)
	if err != nil {
		return out, err
	}
	return out, nil
}
