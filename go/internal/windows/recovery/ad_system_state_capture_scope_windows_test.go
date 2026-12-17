// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"slices"
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADSystemStateCaptureScope(t *testing.T) {
	in, critical, now := systemStateFileFixture()
	mask := uint32(0x10101)
	in.Writers[9].Details.Components[1].FileSets = []ad.VSSFileSet{
		{Kind: "file", Path: systemPlanReserved + "Boot", Filespec: "*", Recursive: true, BackupTypeMask: &mask},
	}
	in.Writers[8].Details.Components[1].Selectable = true
	in.Writers[9].Details.Components[4].Selectable = true
	in.Writers[9].Details.Components[5].Selectable = true
	in.Writers[3].Details.Components[0].Dependencies = []ad.VSSDependency{
		{WriterID: systemWriterClass, ComponentName: "Win32 Services Files"},
		{WriterID: in.Writers[2].WriterID, ComponentName: "Registry"},
	}
	resolve := func(path string) (string, string, error) {
		if path == systemPlanReserved + "Boot" {
			return path, systemPlanReserved, nil
		}
		if strings.HasPrefix(path, `D:\`) {
			return systemFileOutside + path[3:], systemFileOutside, nil
		}
		return systemPlanOS + path[3:], systemPlanOS, nil
	}
	filePlan, err := buildADSystemStateFilePlan(in, critical, now, systemFileExpand, resolve,
		func(string) ([]ADMountedFolder, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	got, err := buildADSystemStateCaptureScope(in, filePlan, ADSystemStateVolumePreflight{}, systemFileExpand, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if got.ComponentCounts["explicit_candidate"] != 17 ||
		got.ComponentCounts["not_selected"] != 3 ||
		got.ComponentCounts["unrequested_inclusions"] != 0 ||
		got.ComponentCounts["asr_critical_volume_metadata_candidate"] != 2 ||
		got.ComponentCounts["asr_other_disk_metadata_candidate"] != 3 ||
		got.ComponentCounts["asr_noncritical_volume_held"] != 2 ||
		len(got.Dependencies) != 2 ||
		got.Dependencies[0].ScopeState != "target_outside_candidate_scope" ||
		got.Dependencies[1].ScopeState != "candidate_target_in_scope" {
		t.Fatalf("component accounting mismatch: %+v %+v", got.ComponentCounts, got.Dependencies)
	}
	if len(got.Declarations) != len(filePlan.Declarations) ||
		got.DeclarationCounts["bcd_payload_scope_review"] != 1 ||
		got.DeclarationCounts["asr_metadata_only_held"] != 2 ||
		got.DeclarationCounts["flag_excluded_component_files_held"] != 1 ||
		got.DeclarationCounts["snapshot_exclusion_matching_unverified"] != 2 ||
		len(got.BCDRoots) != 1 ||
		got.BCDRoots[0].CriticalVolumeState != "observed_critical_volume" ||
		got.BCDRoots[0].VolumeGUID != systemPlanReserved {
		t.Fatalf("declaration accounting mismatch: %+v %+v", got.DeclarationCounts, got.BCDRoots)
	}
	for i, d := range got.Declarations {
		if d.Index != i {
			t.Fatal("declaration identity lost")
		}
		if d.Disposition == "bcd_payload_scope_review" &&
			(d.MaskState != "full_backup_mask_observed" || !d.FullBackupRequired ||
				!d.FullSnapshotRequired || !d.CreatedDuringBackup) {
			t.Fatal("native mask observations lost")
		}
	}
	for _, b := range []string{"system_state_candidate_dependencies_outside_scope",
		"asr_noncritical_volume_scope_review_required", "asr_other_disk_restore_exclusion_review_required",
		"system_state_capture_scope_not_admitted", "writer_coordinated_snapshot_set_not_established",
		"explicit_system_state_special_files_require_review", "system_state_candidate_backup_mask_requires_review"} {
		if !slices.Contains(got.Blockers, b) {
			t.Fatalf("missing blocker %s", b)
		}
	}
	if got.AuthorizationState != "not_performed" || got.CoverageState != "not_established" ||
		got.CaptureState != "not_performed" || got.SelectionState != "candidate_component_scope_review_required" {
		t.Fatal("candidate scope promoted to executable authority")
	}
	// Mandatory nonselectable components cannot be silently ignored.
	in.Writers[8].Details.Components[1].Selectable = false
	in.Writers[9].Details.Components[4].Selectable = false
	in.Writers[9].Details.Components[1].FileSets = nil
	filePlan, err = buildADSystemStateFilePlan(in, critical, now, systemFileExpand, resolve,
		func(string) ([]ADMountedFolder, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	got, err = buildADSystemStateCaptureScope(in, filePlan, ADSystemStateVolumePreflight{}, systemFileExpand, resolve)
	if err != nil || got.ComponentCounts["unrequested_inclusions"] != 2 ||
		!slices.Contains(got.Blockers, "system_state_component_selection_scope_conflict") ||
		!slices.Contains(got.Blockers, "asr_bcd_file_scope_not_observed") {
		t.Fatalf("mandatory inclusions or missing BCD hidden: %+v %v", got.ComponentCounts, err)
	}
	t.Log("SYSTEM_STATE_CAPTURE_SCOPE_FIXTURE_PASS critical_volumes=2 external_volumes_held=2 external_disk_metadata=3 forced_inclusions_reported=true no_authorization=true")
}

func TestADSystemStateFullMask(t *testing.T) {
	masks := []uint32{0, 0x10101, 0x80000100}
	for _, tc := range []struct {
		mask *uint32
		state string
		full, snapshot, created bool
	}{
		{nil, "backup_mask_unavailable", false, false, false},
		{&masks[0], "full_backup_mask_observed", false, false, false},
		{&masks[1], "full_backup_mask_observed", true, true, true},
		{&masks[2], "unknown_backup_mask_bits_held", false, true, false},
	} {
		var row ADSystemStateScopeDeclaration
		interpretADSystemStateFullMask(&row, tc.mask)
		if row.MaskState != tc.state || row.FullBackupRequired != tc.full ||
			row.FullSnapshotRequired != tc.snapshot || row.CreatedDuringBackup != tc.created {
			t.Fatalf("mask interpretation mismatch: %+v", row)
		}
	}
}
