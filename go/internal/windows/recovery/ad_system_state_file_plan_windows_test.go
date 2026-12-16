// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"slices"
	"strings"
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
			return "", "", fmt.Errorf("missing live DRM root")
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
