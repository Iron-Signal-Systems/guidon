// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	adMountLimitPerVolume = 4096
	adMountLimitTotal = 16384
	adMountVolumeLimit = 256
	adNoMoreFiles = syscall.Errno(18)
)

// ADMountedFolder records a native mounted-folder path, not arbitrary junctions.
type ADMountedFolder struct {
	ParentVolume string `json:"parent_volume"`
	RelativePath string `json:"relative_path"`
	MountedVolume string `json:"mounted_volume,omitempty"`
	State string `json:"state"`
	Diagnostic string `json:"diagnostic,omitempty"`
}

// ADMountVolumeObservation records enumeration success independently of lookup.
type ADMountVolumeObservation struct {
	VolumeGUID string `json:"volume_guid"`
	Folders []ADMountedFolder `json:"mounted_folders"`
	State string `json:"state"`
	Diagnostic string `json:"diagnostic,omitempty"`
}

// ADRecursiveRootBoundary relates one declared recursive root to the mounted
// folders beneath it. Ordinary junctions and other reparse tags are unverified.
type ADRecursiveRootBoundary struct {
	DeclaredPath string `json:"declared_path"`
	ResolvedPath string `json:"resolved_path,omitempty"`
	VolumeGUID string `json:"volume_guid,omitempty"`
	RelevantMounts []ADMountedFolder `json:"relevant_mounts"`
	State string `json:"state"`
}

// ADRecoveryBoundaryObservation carries a non-authorizing scope observation
// and the later mount enumeration. The two are not an atomic snapshot.
type ADRecoveryBoundaryObservation struct {
	ObservedUTC time.Time `json:"observed_utc"`
	Candidate ADRecoveryScopeCandidate `json:"candidate"`
	VolumeMounts []ADMountVolumeObservation `json:"volume_mounts"`
	RecursiveRoots []ADRecursiveRootBoundary `json:"recursive_roots"`
	State string `json:"state"`
	OtherReparseState string `json:"other_reparse_state"`
	CoverageState string `json:"coverage_state"`
	CaptureState string `json:"capture_state"`
}

// InspectADRecoveryBoundaries enumerates mounted folders without following
// them, reading files, or expanding the authorized capture scope.
func InspectADRecoveryBoundaries() (ADRecoveryBoundaryObservation, error) {
	candidate, err := InspectADRecoveryScopeCandidate()
	if err != nil {
		return ADRecoveryBoundaryObservation{}, err
	}
	out, err := inspectADRecursiveMounts(candidate, enumerateADMountedFolders)
	if err != nil {
		return ADRecoveryBoundaryObservation{}, err
	}
	out.ObservedUTC = time.Now().UTC()
	return out, nil
}

// A possible crossing is conservatively identified case-insensitively.
// A path prefix alone is not enough: require a directory segment boundary.
func mountUnderRoot(root, volume, relative string) bool {
	g, err := guidRoot(root)
	if err != nil || g != volume {
		return false
	}
	r := strings.ToUpper(strings.TrimRight(root[49:], "\\"))
	m := strings.ToUpper(strings.TrimRight(relative, "\\"))
	return r == "" || m == r || strings.HasPrefix(m, r+"\\")
}

func validateADMountRelative(path string) error {
	if path == "" || !strings.HasSuffix(path, "\\") ||
		strings.ContainsAny(path, ":/*?") || strings.ContainsRune(path, 0) {
		return fmt.Errorf("invalid native relative mounted-folder path")
	}
	for _, part := range strings.Split(strings.TrimSuffix(path, "\\"), "\\") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("invalid mounted-folder segment")
		}
	}
	return nil
}

// inspectADRecursiveMounts makes one enumeration per observed recursive-root
// volume. An unresolved crossing is a review gate, not implicit permission
// to include another volume. A missing crossing does not prove tree coverage.
func inspectADRecursiveMounts(candidate ADRecoveryScopeCandidate, enumerate func(string) ([]ADMountedFolder, error)) (ADRecoveryBoundaryObservation, error) {
	out, err := inspectADDeclaredRecursiveMounts(candidate.DeclaredSets, candidate.RootObservations, enumerate)
	out.Candidate = candidate
	return out, err
}

// Use only the declaration/root projection so an observation-only planner
// does not need to manufacture an AD capture-scope candidate.
func inspectADDeclaredRecursiveMounts(declared []ADDeclaredFileSet, roots []ADWriterPathObservation, enumerate func(string) ([]ADMountedFolder, error)) (ADRecoveryBoundaryObservation, error) {
	out := ADRecoveryBoundaryObservation{
		VolumeMounts: make([]ADMountVolumeObservation, 0),
		RecursiveRoots: make([]ADRecursiveRootBoundary, 0),
		State: "mounted_folder_boundaries_observed",
		OtherReparseState: "not_observed",
		CoverageState: "not_established",
		CaptureState: "not_performed",
	}
	rootMap := make(map[string]ADWriterPathObservation)
	for _, p := range roots {
		if _, ok := rootMap[p.DeclaredPath]; ok {
			return out, fmt.Errorf("duplicate declared root observation")
		}
		rootMap[p.DeclaredPath] = p
	}
	recursive := make(map[string]bool)
	for _, d := range declared {
		if d.Set.Recursive {
			recursive[d.Set.Path] = true
		}
	}
	keys := make([]string, 0, len(recursive))
	for p := range recursive {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		out.State = "no_recursive_roots_declared"
	}
	cache := make(map[string]ADMountVolumeObservation)
	total, relevant := 0, 0
	for _, path := range keys {
		r := ADRecursiveRootBoundary{DeclaredPath: path, RelevantMounts: make([]ADMountedFolder, 0), State: "root_unresolved"}
		p, ok := rootMap[path]
		if !ok || p.State != "root_volume_observed" {
			out.State = "boundary_review_required"
			out.RecursiveRoots = append(out.RecursiveRoots, r)
			continue
		}
		g, err := guidRoot(p.ResolvedPath)
		if err != nil || g != p.VolumeGUID {
			return out, fmt.Errorf("inconsistent recursive root volume")
		}
		r.ResolvedPath, r.VolumeGUID = p.ResolvedPath, g
		v, ok := cache[g]
		if !ok {
			if len(cache) >= adMountVolumeLimit {
				return out, fmt.Errorf("mounted-folder volume limit exceeded")
			}
			folders, err := enumerate(g)
			if len(folders) > adMountLimitPerVolume || len(folders) > adMountLimitTotal-total {
				return out, fmt.Errorf("mounted-folder observation limit exceeded")
			}
			total += len(folders)
			v = ADMountVolumeObservation{VolumeGUID: g, Folders: folders, State: "mounted_folders_enumerated"}
			if err != nil {
				v.State = "enumeration_failed"
				v.Diagnostic = err.Error()
			}
			cache[g] = v
			out.VolumeMounts = append(out.VolumeMounts, v)
		}
		if v.State != "mounted_folders_enumerated" {
			r.State = "mount_enumeration_unavailable"
		} else {
			r.State = "no_registered_mount_crossing_observed"
			for _, m := range v.Folders {
				if mountUnderRoot(r.ResolvedPath, g, m.RelativePath) {
					// Bound repeated root/mount correlations as well as
					// the underlying native enumeration.
					if relevant >= adMountLimitTotal {
						return out, fmt.Errorf("mounted-folder correlation limit exceeded")
					}
					relevant++
					r.RelevantMounts = append(r.RelevantMounts, m)
					r.State = "registered_mount_crossing_requires_review"
				}
			}
		}
		if r.State != "no_registered_mount_crossing_observed" {
			out.State = "boundary_review_required"
		}
		out.RecursiveRoots = append(out.RecursiveRoots, r)
	}
	sort.Slice(out.VolumeMounts, func(i, j int) bool { return out.VolumeMounts[i].VolumeGUID < out.VolumeMounts[j].VolumeGUID })
	return out, nil
}

// FindFirst/NextVolumeMountPointW enumerate only mounted folders on a volume;
// they do not traverse the filesystem or enumerate ordinary junctions.
// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findfirstvolumemountpointw
// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findnextvolumemountpointw
func enumerateADMountedFolders(volume string) (out []ADMountedFolder, err error) {
	g, err := guidRoot(volume)
	if err != nil || len(volume) != 49 || g != volume {
		return nil, fmt.Errorf("invalid canonical volume root")
	}
	first := kernel.NewProc("FindFirstVolumeMountPointW")
	next := kernel.NewProc("FindNextVolumeMountPointW")
	closeProc := kernel.NewProc("FindVolumeMountPointClose")
	for _, p := range []*syscall.LazyProc{first, next, closeProc} {
		if err := p.Find(); err != nil {
			return nil, err
		}
	}
	p, err := syscall.UTF16PtrFromString(volume)
	if err != nil {
		return nil, err
	}
	buf := make([]uint16, 32768)
	out = make([]ADMountedFolder, 0)
	handle, _, callErr := first.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	runtime.KeepAlive(p)
	runtime.KeepAlive(buf)
	if handle == uintptr(syscall.InvalidHandle) {
		if errors.Is(callErr, adNoMoreFiles) {
			return out, nil
		}
		return nil, fmt.Errorf("FindFirstVolumeMountPointW: %w", callErr)
	}
	defer func() {
		rc, _, e := closeProc.Call(handle)
		if rc == 0 {
			err = errors.Join(err, fmt.Errorf("FindVolumeMountPointClose: %w", e))
		}
	}()
	seen := make(map[string]bool)
	for {
		relative, e := nativeString(buf)
		if e != nil {
			return out, e
		}
		if e := validateADMountRelative(relative); e != nil {
			return out, e
		}
		if len(out) >= adMountLimitPerVolume || seen[strings.ToUpper(relative)] {
			return out, fmt.Errorf("duplicate or excessive mounted-folder observations")
		}
		seen[strings.ToUpper(relative)] = true
		m := ADMountedFolder{ParentVolume: volume, RelativePath: relative, State: "mounted_volume_unresolved"}
		target, e := volumeGUID(volume + relative)
		if e == nil {
			target, e = guidRoot(target)
		}
		if e != nil {
			m.Diagnostic = e.Error()
		} else {
			m.MountedVolume = target
			m.State = "mounted_volume_observed"
		}
		out = append(out, m)
		clear(buf)
		rc, _, e := next.Call(handle, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		runtime.KeepAlive(buf)
		if rc == 0 {
			if errors.Is(e, adNoMoreFiles) {
				break
			}
			return out, fmt.Errorf("FindNextVolumeMountPointW: %w", e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RelativePath < out[j].RelativePath })
	return out, nil
}
