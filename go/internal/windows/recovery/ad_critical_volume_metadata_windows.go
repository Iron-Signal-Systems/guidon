// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unicode"
	"unsafe"
)

// ADCriticalVolumeMetadata separates independent native observations.
// Failure to query space or mount paths does not discard filesystem identity.
type ADCriticalVolumeMetadata struct {
	FileSystemState string                      `json:"file_system_state"`
	FileSystem      *ADCriticalVolumeFileSystem `json:"file_system,omitempty"`
	SpaceState      string                      `json:"space_state"`
	Space           *ADCriticalVolumeSpace      `json:"space,omitempty"`
	MountPathState  string                      `json:"mount_path_state"`
	MountPaths      []string                    `json:"mount_paths"`
	Diagnostics     []string                    `json:"diagnostics"`
}

// ADCriticalVolumeFileSystem is native volume information, not partition
// identity or proof that Guidon can recover this filesystem.
type ADCriticalVolumeFileSystem struct {
	Name         string `json:"name"`
	Label        string `json:"label"`
	SerialNumber uint32 `json:"serial_number"`
	Flags        uint32 `json:"flags"`
}

// ADCriticalVolumeSpace preserves GetDiskFreeSpaceExW caller-specific
// capacity/free values, separately from the physical disk extent length.
// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getdiskfreespaceexw
type ADCriticalVolumeSpace struct {
	CallerCapacityBytes uint64 `json:"caller_capacity_bytes"`
	TotalFreeBytes      uint64 `json:"total_free_bytes"`
	CallerFreeBytes     uint64 `json:"caller_free_bytes"`
}

// readADCriticalVolumeMetadata uses only the exact WSB volume GUID root.
// In particular, it does not impose the NTFS destination policy on a
// potentially unlettered FAT32 system/EFI volume.
func readADCriticalVolumeMetadata(volume string) ADCriticalVolumeMetadata {
	out := ADCriticalVolumeMetadata{
		FileSystemState: "file_system_unavailable",
		SpaceState: "space_unavailable",
		MountPathState: "mount_paths_unavailable",
		MountPaths: []string{}, Diagnostics: []string{},
	}
	guid, err := guidRoot(volume)
	if err != nil || guid != volume || len(volume) != 49 {
		out.Diagnostics = append(out.Diagnostics, "invalid canonical critical volume GUID")
		return out
	}
	p, err := syscall.UTF16PtrFromString(volume)
	if err != nil {
		out.Diagnostics = append(out.Diagnostics, err.Error())
		return out
	}
	if fs, err := readADCriticalVolumeFileSystem(p); err == nil {
		out.FileSystem, out.FileSystemState = fs, "file_system_observed"
	} else {
		out.Diagnostics = append(out.Diagnostics, err.Error())
	}
	if space, err := readADCriticalVolumeSpace(p); err == nil {
		out.Space, out.SpaceState = space, "space_observed"
	} else {
		out.Diagnostics = append(out.Diagnostics, err.Error())
	}
	if paths, err := readADCriticalVolumeMountPaths(p); err == nil {
		out.MountPaths, out.MountPathState = paths, "mount_paths_observed"
	} else {
		out.Diagnostics = append(out.Diagnostics, err.Error())
	}
	runtime.KeepAlive(p)
	return out
}

func readADCriticalVolumeFileSystem(p *uint16) (*ADCriticalVolumeFileSystem, error) {
	// GetVolumeInformationW accepts an empty volume label. The filesystem
	// name itself must be present and NUL-terminated in the bounded buffer.
	// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationw
	info := kernel.NewProc("GetVolumeInformationW")
	if err := info.Find(); err != nil {
		return nil, err
	}
	label, fs := make([]uint16, 261), make([]uint16, 64)
	out := ADCriticalVolumeFileSystem{}
	rc, _, err := info.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&label[0])), uintptr(len(label)),
		uintptr(unsafe.Pointer(&out.SerialNumber)), 0, uintptr(unsafe.Pointer(&out.Flags)),
		uintptr(unsafe.Pointer(&fs[0])), uintptr(len(fs)))
	runtime.KeepAlive(p)
	runtime.KeepAlive(label)
	runtime.KeepAlive(fs)
	runtime.KeepAlive(&out)
	if rc == 0 {
		return nil, fmt.Errorf("GetVolumeInformationW: %w", err)
	}
	var e error
	out.Name, e = nativeString(fs)
	if e != nil {
		return nil, e
	}
	if label[0] != 0 {
		out.Label, e = nativeString(label)
		if e != nil {
			return nil, e
		}
	}
	return &out, nil
}

func readADCriticalVolumeSpace(p *uint16) (*ADCriticalVolumeSpace, error) {
	proc := kernel.NewProc("GetDiskFreeSpaceExW")
	if err := proc.Find(); err != nil {
		return nil, err
	}
	out := ADCriticalVolumeSpace{}
	rc, _, err := proc.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&out.CallerFreeBytes)),
		uintptr(unsafe.Pointer(&out.CallerCapacityBytes)), uintptr(unsafe.Pointer(&out.TotalFreeBytes)))
	runtime.KeepAlive(p)
	runtime.KeepAlive(&out)
	if rc == 0 {
		return nil, fmt.Errorf("GetDiskFreeSpaceExW: %w", err)
	}
	// Caller capacity can be quota-limited, so total free bytes need not
	// be <= caller capacity. Caller-available free bytes must fit both.
	if out.CallerFreeBytes > out.CallerCapacityBytes || out.CallerFreeBytes > out.TotalFreeBytes {
		return nil, fmt.Errorf("inconsistent critical volume free-space observation")
	}
	return &out, nil
}

func readADCriticalVolumeMountPaths(p *uint16) ([]string, error) {
	// The native MULTI_SZ is bounded. An unlettered volume can legitimately
	// have no returned drive letters or mounted-folder paths.
	// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getvolumepathnamesforvolumenamew
	proc := kernel.NewProc("GetVolumePathNamesForVolumeNameW")
	if err := proc.Find(); err != nil {
		return nil, err
	}
	buf := make([]uint16, 32768)
	var n uint32
	rc, _, err := proc.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&n)))
	runtime.KeepAlive(p)
	runtime.KeepAlive(buf)
	runtime.KeepAlive(&n)
	if rc == 0 {
		return nil, fmt.Errorf("GetVolumePathNamesForVolumeNameW: %w", err)
	}
	return decodeADCriticalVolumeMountPaths(buf, n)
}

// decodeADCriticalVolumeMountPaths accepts only the returned complete
// MULTI_SZ, retaining paths as observations rather than opening them.
func decodeADCriticalVolumeMountPaths(buf []uint16, n uint32) ([]string, error) {
	if n == 0 || n > 32768 || uint64(n) > uint64(len(buf)) {
		return nil, fmt.Errorf("invalid volume mount-path list length")
	}
	b := buf[:n]
	out := []string{}
	seen := map[string]bool{}
	for i := 0; i < len(b); {
		start := i
		for i < len(b) && b[i] != 0 {
			i++
		}
		if i == len(b) {
			return nil, fmt.Errorf("unterminated volume mount-path string")
		}
		if i == start {
			// Empty list may be one or two NULs. A nonempty list must
			// have precisely its final extra NUL, not a hidden tail.
			if len(out) == 0 && len(b) == 2 && b[1] == 0 {
				return out, nil
			}
			if i != len(b)-1 {
				return nil, fmt.Errorf("unexpected data after volume mount-path terminator")
			}
			sort.Strings(out)
			return out, nil
		}
		path := syscall.UTF16ToString(b[start:i])
		key := strings.ToUpper(path)
		if len(path) < 3 || !((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) ||
			path[1:3] != ":\\" || !strings.HasSuffix(path, "\\") ||
			strings.IndexFunc(path, unicode.IsControl) >= 0 || seen[key] || len(out) >= 4096 {
			return nil, fmt.Errorf("invalid or duplicate native volume mount path")
		}
		seen[key] = true
		out = append(out, path)
		i++
	}
	return nil, fmt.Errorf("missing final volume mount-path terminator")
}
