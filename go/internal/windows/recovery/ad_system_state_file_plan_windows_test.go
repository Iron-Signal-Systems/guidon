// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

const systemFileOutside = `\\?\Volume{58388df4-c3a2-40d7-ac4f-1a55783353fe}\`

func systemStateFileFixture() (ad.VSSInventory, []Target, time.Time) {
	in, critical, now := systemStatePlanFixture()
	mask := uint32(0x55)
	for i := range in.Writers {
		w := &in.Writers[i]
		w.Details.SnapshotExclusionsState = "snapshot_exclusions_observed"
		for j := range w.Details.Components {
			for k := range w.Details.Components[j].FileSets {
				set := &w.Details.Components[j].FileSets[k]
				set.Kind, set.BackupTypeMask = "file", &mask
			}
		}
	}
	for _, i := range []int{0, 1} {
		in.Writers[i].Details.Components[0].FileSets[0].Recursive = true
	}
	in.Writers[0].Details.Components[0].FileSets[0].AlternateLocation = `E:\alternate`
	sys := &in.Writers[8]
	sys.Details.Components[1].FileSets[0].Path = `E:\flag-excluded`
	sys.IncludeFileCount, sys.ExcludeFileCount = 1, 1
	sys.Details.IncludeFileSets = []ad.VSSFileSet{{Kind: "include", Path: `C:\fixture`, Filespec: "*.dll", BackupTypeMask: &mask}}
	sys.Details.ExcludeFileSets = []ad.VSSFileSet{{Kind: "exclude", Path: `C:\exclude`, Filespec: "*", Recursive: true}}
	sys.Details.AlternateMappings = []ad.VSSFileSet{{Kind: "restore_mapping", Path: `E:\restore`, Filespec: "*", AlternateLocation: `F:\target`}}
	asr := &in.Writers[9]
	asr.IncludeFileCount = 1
	asr.Details.IncludeFileSets = []ad.VSSFileSet{{Kind: "include", Path: `E:\asr-writer`, Filespec: "*", BackupTypeMask: &mask}}
	asr.Details.Components[0].FileSets = []ad.VSSFileSet{{Kind: "file", Path: `E:\asr-component`, Filespec: "*", BackupTypeMask: &mask}}
	in.Writers[10].Details.SnapshotExclusions = []ad.VSSFileSet{
		{Kind: "snapshot_exclude", Path: `C:\exclude`, Filespec: "*.tmp"},
		{Kind: "snapshot_exclude", Path: `D:\optimizer`, Filespec: "*", Recursive: true},
	}
	return in, critical, now
}

func systemFileExpand(path string) (string, error) {
	return strings.ReplaceAll(path, "%ProgramData%", `C:\ProgramData`), nil
}

func TestADSystemStateFilePlan(t *testing.T) {
	in, critical, now := systemStateFileFixture()
	calls := map[string]int{}
	resolve := func(path string) (string, string, error) {
		calls[path]++
		switch path {
		case `C:\fixture`, `C:\exclude`:
			return systemPlanOS + path[3:], systemPlanOS, nil
		case `D:\optimizer`:
			return systemFileOutside + "optimizer", systemFileOutside, nil
		case `C:\ProgramData\Microsoft\Windows\DRM\`:
			return "", "", &sourceMetadataOpenError{path: path, err: syscall.ERROR_FILE_NOT_FOUND}
		default:
			t.Fatalf("unexpected root lookup %q", path)
			return "", "", nil
		}
	}
	mountCalls := 0
	got, err := buildADSystemStateFilePlan(in, critical, now, systemFileExpand, resolve, func(volume string) ([]ADMountedFolder, error) {
		mountCalls++
		if volume != systemPlanOS {
			t.Fatalf("unexpected mounted-folder enumeration %s", volume)
		}
		return []ADMountedFolder{
			{ParentVolume: volume, RelativePath: `fixture\mounted\`, MountedVolume: systemFileOutside, State: "mounted_volume_observed"},
			{ParentVolume: volume, RelativePath: `fixture-other\`, MountedVolume: systemFileOutside, State: "mounted_volume_observed"},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for role, want := range map[string]int{
		"required_component": 9, "writer_include_review": 1, "flag_excluded_component": 1,
		"asr_metadata": 2, "writer_exclusion": 1, "snapshot_exclusion": 2, "restore_mapping": 1,
	} {
		if got.DeclarationCounts[role] != want {
			t.Fatalf("declaration role %s got %d want %d", role, got.DeclarationCounts[role], want)
		}
	}
	if len(got.Declarations) != 17 || len(got.SnapshotExclusionWriters) != 11 || len(calls) != 4 || len(got.Roots) != 4 ||
		got.SourceRoots != 1 || got.ExclusionRoots != 3 || got.UnresolvedSourceRoots != 0 || got.UnresolvedExclusionRoots != 1 ||
		got.MissingLiveExclusionRoots != 1 || got.UnboundVolumeRelativeExclusionRoots != 0 || got.OtherUnresolvedExclusionRoots != 0 ||
		!slices.Equal(got.SourceVolumes, []string{systemPlanOS}) || len(got.SourceVolumesOutsideCritical) != 0 ||
		!slices.Equal(got.CriticalVolumesWithoutRoots, []string{systemPlanReserved}) {
		t.Fatalf("declaration, root, or source volume accounting mismatch: %+v", got)
	}
	for path, n := range calls {
		if n != 1 {
			t.Fatalf("duplicate root lookup %s: %d", path, n)
		}
	}
	if mountCalls != 1 || len(got.RecursiveRoots) != 1 || len(got.RecursiveRoots[0].RelevantMounts) != 1 ||
		got.RecursiveRoots[0].RelevantMounts[0].RelativePath != `fixture\mounted\` ||
		got.MountBoundaryState != "boundary_review_required" || got.OtherReparseState != "not_observed" {
		t.Fatal("recursive root boundary accounting mismatch")
	}
	for _, d := range got.Declarations {
		switch d.Role {
		case "asr_metadata", "flag_excluded_component", "restore_mapping":
			if d.RootObservationRequested || d.FileSpecState != "not_evaluated" {
				t.Fatal("held declaration interpreted as an active root")
			}
		case "required_component":
			if d.Component == nil || d.Set.BackupTypeMask == nil || *d.Set.BackupTypeMask != 0x55 {
				t.Fatal("component identity or native mask lost")
			}
		}
	}
	if got.SpecialFiles.DRMExclusion == nil || !got.SpecialFiles.DRMExclusion.Recursive ||
		got.SpecialFiles.LicensingState != "explicit_licensing_file_list_not_established" ||
		got.State != "system_state_file_plan_review_required" || got.CoverageState != "not_established" ||
		got.CaptureState != "not_performed" || got.AuthorizationState != "not_performed" ||
		got.SystemState.ADCoreCandidateWriters != 3 {
		t.Fatal("special-file or non-authorizing policy mismatch")
	}
	for _, b := range []string{"system_state_exclusion_roots_unresolved", "system_state_alternate_source_requires_review",
		"system_state_alternate_restore_mapping_requires_review", "system_state_recursive_mount_boundaries_require_review",
		"explicit_system_state_special_files_require_review", "system_state_file_selection_and_exclusions_unverified"} {
		if !slices.Contains(got.Blockers, b) {
			t.Fatalf("missing blocker %s", b)
		}
	}
	t.Log("SYSTEM_STATE_FILE_PLAN_FIXTURE_PASS declarations=17 source_roots=1 exclusion_roots=3 source_volumes=1 mounts=1 asr_and_flag_excluded_held=true")
}

func TestADSystemStateFilePlanUnresolved(t *testing.T) {
	in, critical, now := systemStateFileFixture()
	in.Writers[4].Details.Components[0].FileSets[0].Path = `D:\outside`
	in.Writers[5].Details.Components[0].FileSets[0].Path = `\\server\share`
	in.Writers[6].Details.Components[0].FileSets[0].Filespec = `sub\*`
	in.Writers[6].Details.Components[0].FileSets[0].BackupTypeMask = nil
	in.Writers[7].Details.SnapshotExclusionsState = "extended_interface_unavailable"
	resolve := func(path string) (string, string, error) {
		if strings.HasPrefix(path, `\\`) {
			t.Fatalf("unsafe root passed to resolver: %s", path)
		}
		if strings.HasPrefix(path, "D:") {
			return systemFileOutside + path[3:], systemFileOutside, nil
		}
		return systemPlanOS + path[3:], systemPlanOS, nil
	}
	got, err := buildADSystemStateFilePlan(in, critical, now, systemFileExpand, resolve, func(string) ([]ADMountedFolder, error) {
		return nil, fmt.Errorf("native mount enumeration unavailable")
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{
		"system_state_source_roots_unresolved", "system_state_source_volume_outside_critical_inventory",
		"system_state_file_specification_requires_review", "system_state_backup_type_mask_unavailable",
		"system_state_snapshot_exclusion_inventory_unavailable", "system_state_recursive_mount_boundaries_require_review",
	} {
		if !slices.Contains(got.Blockers, b) {
			t.Fatalf("missing blocker %s", b)
		}
	}
	if got.SourceRoots != 3 || got.UnresolvedSourceRoots != 1 ||
		!slices.Equal(got.SourceVolumesOutsideCritical, []string{systemFileOutside}) ||
		len(got.RecursiveRoots) != 1 || got.RecursiveRoots[0].State != "mount_enumeration_unavailable" {
		t.Fatal("unresolved roots, outside volume or unavailable mount enumeration misreported")
	}
}

func TestADSystemStateFilePlanRefusals(t *testing.T) {
	for _, change := range []func(*ad.VSSInventory){
		func(in *ad.VSSInventory) { in.Writers[0].Details.Components[0].FileSets[0].Kind = "exclude" },
		func(in *ad.VSSInventory) { in.Writers[0].Details.Components[0].FileSets[0].Path = "" },
		func(in *ad.VSSInventory) { in.Writers[8].IncludeFileCount++ },
		func(in *ad.VSSInventory) { in.Writers[10].Details.SnapshotExclusionsState = "extended_interface_unavailable" },
	} {
		in, critical, now := systemStateFileFixture()
		change(&in)
		if _, err := buildADSystemStateFilePlan(in, critical, now,
			func(string) (string, error) { t.Fatal("invalid declarations reached path lookup"); return "", nil },
			nil, nil); err == nil {
			t.Fatal("accepted inconsistent declaration inventory")
		}
	}
	in, critical, now := systemStateFileFixture()
	for i := 0; i < 4096; i++ {
		in.Writers[0].Details.Components[0].FileSets = append(in.Writers[0].Details.Components[0].FileSets,
			ad.VSSFileSet{Kind: "file", Path: fmt.Sprintf("C:\\root-%d", i), Filespec: "*"})
	}
	if _, err := buildADSystemStateFilePlan(in, critical, now, nil, nil, nil); err == nil {
		t.Fatal("accepted excessive root inventory")
	}
	for _, path := range []string{`relative`, `\\server\share`, `\\.\PhysicalDrive0`, `C:\a\..\b`, `C:\a\*`, `C:\NUL.txt`, `C:\COM1`, `C:\a:stream`, "C:\\control\n"} {
		if validateSystemStateFileRoot(path) == nil {
			t.Fatalf("unsafe root accepted: %q", path)
		}
	}
	for _, path := range []string{`C:\`, `C:\Windows\System32`, systemPlanOS, systemPlanOS + "Windows"} {
		if err := validateSystemStateFileRoot(path); err != nil {
			t.Fatalf("valid local root refused: %s: %v", path, err)
		}
	}
}

func TestADSystemStateMountCorrelationBound(t *testing.T) {
	// Different declarations may resolve to the same path. Bound repeated
	// mount correlations even when native enumeration happens only once.
	var declarations []ADDeclaredFileSet
	var roots []ADWriterPathObservation
	for i := 0; i < 5; i++ {
		path := fmt.Sprintf("C:\\root-%d", i)
		declarations = append(declarations, ADDeclaredFileSet{Set: ad.VSSFileSet{Path: path, Recursive: true}})
		roots = append(roots, ADWriterPathObservation{DeclaredPath: path, ResolvedPath: systemPlanOS, VolumeGUID: systemPlanOS, State: "root_volume_observed"})
	}
	if _, err := inspectADDeclaredRecursiveMounts(declarations, roots, func(volume string) ([]ADMountedFolder, error) {
		folders := make([]ADMountedFolder, adMountLimitPerVolume)
		for i := range folders {
			folders[i] = ADMountedFolder{ParentVolume: volume, RelativePath: fmt.Sprintf("mount-%d\\", i), State: "mounted_volume_unresolved"}
		}
		return folders, nil
	}); err == nil {
		t.Fatal("accepted excessive repeated root/mount correlations")
	}
}

// TestADSystemStateExclusionDisposition exercises the DC16 exclusion shapes
// without touching any of the real directories or assigning a volume scope.
func TestADSystemStateExclusionDisposition(t *testing.T) {
	in, critical, now := systemStateFileFixture()
	const relative = `\System Volume Information\Heat`
	extras := []ad.VSSFileSet{
		{Kind: "snapshot_exclude", Path: `C:\absent-path`, Filespec: "*", Recursive: true},
		{Kind: "snapshot_exclude", Path: `C:\denied`, Filespec: "*", Recursive: true},
		{Kind: "snapshot_exclude", Path: `C:\late-not-found`, Filespec: "*"},
		{Kind: "snapshot_exclude", Path: `C:\text-only`, Filespec: "*"},
		{Kind: "snapshot_exclude", Path: relative, Filespec: "*.*", Recursive: true},
		{Kind: "snapshot_exclude", Path: relative, Filespec: "*.tmp"},
	}
	in.Writers[10].Details.SnapshotExclusions = append(in.Writers[10].Details.SnapshotExclusions, extras...)
	calls := map[string]int{}
	resolve := func(path string) (string, string, error) {
		calls[path]++
		switch path {
		case `C:\fixture`, `C:\exclude`:
			return systemPlanOS + path[3:], systemPlanOS, nil
		case `D:\optimizer`:
			return systemFileOutside + "optimizer", systemFileOutside, nil
		case `C:\ProgramData\Microsoft\Windows\DRM\`:
			return "", "", &sourceMetadataOpenError{path: path, err: syscall.ERROR_FILE_NOT_FOUND}
		case `C:\absent-path`:
			return "", "", &sourceMetadataOpenError{path: path, err: syscall.ERROR_PATH_NOT_FOUND}
		case `C:\denied`:
			return "", "", &sourceMetadataOpenError{path: path, err: syscall.ERROR_ACCESS_DENIED}
		case `C:\late-not-found`:
			return "", "", fmt.Errorf("final path lookup failed: %w", syscall.ERROR_FILE_NOT_FOUND)
		case `C:\text-only`:
			return "", "", fmt.Errorf("The system cannot find the file specified.")
		default:
			t.Fatalf("unexpected native lookup: %q", path)
			return "", "", nil
		}
	}
	got, err := buildADSystemStateFilePlan(in, critical, now, systemFileExpand, resolve, func(string) ([]ADMountedFolder, error) {
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.ExclusionRoots != 8 || got.UnresolvedExclusionRoots != 6 ||
		got.MissingLiveExclusionRoots != 2 || got.UnboundVolumeRelativeExclusionRoots != 1 ||
		got.OtherUnresolvedExclusionRoots != 3 || len(got.Declarations) != 23 ||
		got.DeclarationCounts["snapshot_exclusion"] != 8 || len(calls) != 8 ||
		got.UnresolvedSourceRoots != 0 || !slices.Equal(got.SourceVolumes, []string{systemPlanOS}) {
		t.Fatalf("exclusion dispositions miscounted: %+v", got)
	}
	type expected struct {
		state, stage string
		code uint32 // zero means no native error code was established
	}
	want := map[string]expected{
		`%ProgramData%\Microsoft\Windows\DRM\`: {"live_root_not_found", "open_source_metadata", 2},
		`C:\absent-path`: {"live_root_not_found", "open_source_metadata", 3},
		`C:\denied`: {"native_access_denied", "open_source_metadata", 5},
		`C:\late-not-found`: {"root_resolution_failed", "resolve_source_metadata", 2},
		`C:\text-only`: {"root_resolution_failed", "resolve_source_metadata", 0},
		relative: {"volume_relative_exclusion_scope_unbound", "bind_volume_relative_exclusion", 0},
	}
	for _, root := range got.Roots {
		expected, ok := want[root.DeclaredPath]
		if !ok {
			if root.State != "root_volume_observed" || root.ResolutionState != "root_volume_observed" ||
				root.FailureStage != "" || root.Win32ErrorCode != nil {
				t.Fatalf("successful root has failure disposition: %+v", root)
			}
			continue
		}
		if root.State != "root_unresolved" || root.ResolutionState != expected.state ||
			root.FailureStage != expected.stage || root.VolumeGUID != "" || root.ResolvedPath != "" ||
			(expected.code == 0 && root.Win32ErrorCode != nil) ||
			(expected.code != 0 && (root.Win32ErrorCode == nil || *root.Win32ErrorCode != expected.code)) {
			t.Fatalf("incorrect root disposition: %+v", root)
		}
		delete(want, root.DeclaredPath)
	}
	if len(want) != 0 || calls[relative] != 0 {
		t.Fatal("a held exclusion was dropped or looked up")
	}
	if !slices.Contains(got.Blockers, "system_state_volume_relative_exclusion_scope_unbound") ||
		!slices.Contains(got.Blockers, "system_state_exclusion_roots_unresolved") ||
		!slices.Contains(got.Blockers, "system_state_file_selection_and_exclusions_unverified") ||
		got.CoverageState != "not_established" || got.CaptureState != "not_performed" ||
		got.AuthorizationState != "not_performed" {
		t.Fatal("exclusion disposition promoted coverage or authority")
	}
	t.Log("SYSTEM_STATE_EXCLUSION_FIXTURE_PASS missing_live=2 volume_relative_unbound=1 other_unresolved=3 no_implicit_volume_binding=true")
}

func TestADSystemStateExclusionRefusals(t *testing.T) {
	// Root-relative exclusion syntax must never permit a source lookup,
	// nor be applied to an ambiguous path, UNC path or a device name.
	for _, tc := range []struct {
		path string
		source bool
	}{
		{`\System Volume Information\Heat`, true},
		{`\\server\share`, false},
		{`\\.\PhysicalDrive0`, false},
		{`\..\unsafe`, false},
		{`\NUL.txt`, false},
		{`\foo\*`, false},
		{`relative\path`, false},
		{`C:relative`, false},
	} {
		root := observeSystemStateFileRoot(tc.path, ADSystemStateFileRoot{Source: tc.source, Exclusion: true}, systemFileExpand,
			func(string) (string, string, error) {
				t.Fatal("unsafe or source-relative declaration reached native resolver")
				return "", "", nil
			})
		if root.State != "root_unresolved" || root.ResolutionState != "root_resolution_failed" ||
			root.FailureStage != "validate_expanded_path" || root.Win32ErrorCode != nil || root.VolumeGUID != "" {
			t.Fatalf("unsafe declaration classified as eligible: %+v", root)
		}
	}
	// Numeric not-found from an earlier native expansion stage must not
	// be confused with open failure.
	root := observeSystemStateFileRoot(`%Unresolved%\file`, ADSystemStateFileRoot{Exclusion: true},
		func(string) (string, error) { return "", syscall.ERROR_PATH_NOT_FOUND }, nil)
	if root.ResolutionState != "root_resolution_failed" || root.FailureStage != "expand_environment" ||
		root.Win32ErrorCode == nil || *root.Win32ErrorCode != 3 {
		t.Fatal("expansion failure promoted to missing live root")
	}
	// Missing live source remains a source failure even when the same root
	// is an exclusion as well. It cannot establish a source volume.
	in, critical, now := systemStateFileFixture()
	in.Writers[10].Details.SnapshotExclusions = append(in.Writers[10].Details.SnapshotExclusions,
		ad.VSSFileSet{Kind: "snapshot_exclude", Path: `C:\fixture`, Filespec: "*"})
	got, err := buildADSystemStateFilePlan(in, critical, now, systemFileExpand,
		func(path string) (string, string, error) {
			if path == `C:\fixture` {
				return "", "", &sourceMetadataOpenError{path: path, err: syscall.ERROR_FILE_NOT_FOUND}
			}
			return systemPlanOS + "other", systemPlanOS, nil
		}, func(string) ([]ADMountedFolder, error) {
			t.Fatal("missing source root reached mounted-folder enumeration")
			return nil, nil
		})
	if err != nil || got.UnresolvedSourceRoots != 1 || got.MissingLiveExclusionRoots != 1 ||
		len(got.SourceVolumes) != 0 || !slices.Contains(got.Blockers, "system_state_source_roots_unresolved") {
		t.Fatalf("shared missing source incorrectly accepted: %+v %v", got, err)
	}
}

func TestADSystemStateNativeMissingExclusionRoot(t *testing.T) {
	// A fresh temporary directory is confined to the native test fixture.
	// No protected paths, privileges, snapshot or file data are involved.
	path := filepath.Join(t.TempDir(), "absent")
	_, _, err := resolveSourceMetadata(path, 0)
	var openErr *sourceMetadataOpenError
	if !errors.As(err, &openErr) || (!errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) && !errors.Is(err, syscall.ERROR_PATH_NOT_FOUND)) {
		t.Fatalf("native missing metadata open failed to retain stage/code: %v", err)
	}
	root := observeSystemStateFileRoot(path, ADSystemStateFileRoot{Exclusion: true}, expandSourcePath, resolveSource)
	if root.State != "root_unresolved" || root.ResolutionState != "live_root_not_found" ||
		root.FailureStage != "open_source_metadata" || root.Win32ErrorCode == nil ||
		(*root.Win32ErrorCode != 2 && *root.Win32ErrorCode != 3) || root.VolumeGUID != "" {
		t.Fatalf("native missing exclusion disposition mismatch: %+v", root)
	}
	t.Logf("NATIVE_MISSING_EXCLUSION_ROOT_PASS win32_code=%d snapshot_absence_unverified=true", *root.Win32ErrorCode)
}
