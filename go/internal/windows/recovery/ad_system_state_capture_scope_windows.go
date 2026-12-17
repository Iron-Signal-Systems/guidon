// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADSystemStateCaptureScope is a review candidate, not a signed or executable
// contract. ASR metadata never authorizes raw disk payload or disk changes.
type ADSystemStateCaptureScope struct {
	Policy                     string                         `json:"policy"`
	State                      string                         `json:"state"`
	SelectionState             string                         `json:"selection_state"`
	BackupTypeState            string                         `json:"backup_type_state"`
	ComponentModeRequired      bool                           `json:"component_mode_required"`
	BootableSystemStateRequired bool                          `json:"bootable_system_state_required"`
	Components                 []ADSystemStateScopeComponent   `json:"components"`
	ComponentCounts            map[string]int                  `json:"component_counts"`
	Dependencies               []ADSystemStateScopeDependency  `json:"dependencies"`
	Declarations               []ADSystemStateScopeDeclaration `json:"declarations"`
	DeclarationCounts          map[string]int                  `json:"declaration_counts"`
	BCDRoots                   []ADSystemStateFileRoot         `json:"bcd_roots"`
	FilePlan                   ADSystemStateFilePlan           `json:"file_plan"`
	VolumePreflight            ADSystemStateVolumePreflight    `json:"volume_preflight"`
	Blockers                   []string                       `json:"blockers"`
	CoverageState              string                         `json:"coverage_state"`
	CaptureState               string                         `json:"capture_state"`
	AuthorizationState         string                         `json:"authorization_state"`
}

// ADSystemStateScopeComponent distinguishes requested and modeled inclusions.
type ADSystemStateScopeComponent struct {
	ad.ADComponentCandidate
	Requirement     string `json:"requirement"`
	CandidateWanted bool   `json:"candidate_wanted"`
	FlagRequired    bool   `json:"flag_required"`
}

// ADSystemStateScopeDependency records a dependency of a modeled inclusion.
type ADSystemStateScopeDependency struct {
	ad.VSSDependencyEdge
	ScopeState string `json:"scope_state"`
}

// ADSystemStateScopeDeclaration indexes FilePlan.Declarations (zero-based),
// preserving the exact path, pattern, component and mask there only once.
type ADSystemStateScopeDeclaration struct {
	Index               int    `json:"index"`
	Disposition         string `json:"disposition"`
	MaskState           string `json:"mask_state"`
	FullBackupRequired  bool   `json:"full_backup_required"`
	FullSnapshotRequired bool  `json:"full_snapshot_required"`
	CreatedDuringBackup bool   `json:"created_during_backup"`
}

// InspectADSystemStateCaptureScope uses the same native writer inventory and
// WSB/ASR identities for both capability and component review. No components
// are added, no snapshot set is defined, and no file payload is read.
func InspectADSystemStateCaptureScope() (ADSystemStateCaptureScope, error) {
	var inventory ad.VSSInventory
	var filePlan ADSystemStateFilePlan
	var criticalPlan ADSystemStateCriticalVolumePlan
	support, err := ad.DiscoverVSSComponentsWithVolumeSupport(func(in ad.VSSInventory) ([]string, error) {
		inventory = in
		var err error
		filePlan, criticalPlan, err = inspectADSystemStateFileAndCriticalPlan(in)
		if err != nil {
			return nil, err
		}
		return criticalVolumeSupportSources(criticalPlan)
	})
	if err != nil {
		return ADSystemStateCaptureScope{}, err
	}
	preflight, err := buildADSystemStateVolumePreflight(criticalPlan, support)
	if err != nil {
		return ADSystemStateCaptureScope{}, err
	}
	return buildADSystemStateCaptureScope(inventory, filePlan, preflight, expandSourcePath, resolveSource)
}

// Compute the proposed component closure and disposition of every declaration.
// Mandatory/implicit additions and cross-scope dependencies block review,
// rather than silently widening the existing signed AD-core policy.
func buildADSystemStateCaptureScope(inventory ad.VSSInventory, filePlan ADSystemStateFilePlan,
	preflight ADSystemStateVolumePreflight, expand func(string) (string, error),
	resolve func(string) (string, string, error)) (ADSystemStateCaptureScope, error) {
	out := ADSystemStateCaptureScope{
		Policy: "system_state_capture_scope_candidate_v1", State: "system_state_capture_scope_review_required",
		SelectionState: "candidate_component_closure_observed",
		BackupTypeState: "full_backup_mask_review_only_backup_type_not_selected",
		ComponentModeRequired: true, BootableSystemStateRequired: true,
		Components: []ADSystemStateScopeComponent{}, ComponentCounts: map[string]int{},
		Dependencies: []ADSystemStateScopeDependency{}, Declarations: []ADSystemStateScopeDeclaration{},
		DeclarationCounts: map[string]int{}, BCDRoots: []ADSystemStateFileRoot{},
		FilePlan: filePlan, VolumePreflight: preflight,
		CoverageState: "not_established", CaptureState: "not_performed", AuthorizationState: "not_performed",
	}
	blockers := map[string]bool{
		"system_state_capture_scope_not_admitted": true,
		"writer_coordinated_snapshot_set_not_established": true,
		"system_state_backup_type_not_selected": true,
		"system_state_payload_coverage_not_established": true,
	}
	for _, list := range [][]string{filePlan.Blockers, preflight.Blockers} {
		for _, b := range list {
			blockers[b] = true
		}
	}
	holdSelection := func(b string) {
		blockers[b] = true
		out.SelectionState = "candidate_component_scope_review_required"
	}
	volumes := map[string]bool{}
	disks := map[uint32]bool{}
	for _, v := range filePlan.SystemState.CriticalVolumes {
		volumes[v.VolumeGUID] = true
		disks[v.DiskNumber] = true
	}
	if len(filePlan.SystemState.Writers) != len(inventory.Writers) {
		return out, fmt.Errorf("scope writer inventory mismatch")
	}
	wanted := map[ad.VSSComponentRef]bool{}
	selected := map[ad.VSSComponentRef]bool{}
	participant := map[string]bool{}
	requirements := map[ad.VSSComponentRef]string{}
	for i, w := range inventory.Writers {
		observed := filePlan.SystemState.Writers[i]
		if observed.WriterID != w.WriterID || observed.InstanceID != w.InstanceID ||
			w.Details == nil || len(observed.Components) != len(w.Details.Components) {
			return out, fmt.Errorf("scope writer identity mismatch")
		}
		required := []ad.VSSComponentRef{}
		isSystem := w.Usage == systemStateBootableUsage || w.Usage == systemStateServiceUsage
		for _, c := range observed.Components {
			kind, want := "outside_system_state_writer", false
			switch {
			case !isSystem:
			case !c.FlagRequired:
				kind = "flag_excluded_component"
			case c.Flags & ^uint32(knownVSSComponentFlags) != 0:
				kind = "unknown_component_flags_held"
				holdSelection("system_state_component_flags_require_review")
			case strings.EqualFold(w.WriterID, asrWriterClass):
				switch c.Disposition {
				case "asr_recovery_metadata_observed":
					kind, want = "asr_recovery_metadata_candidate", true
				case "asr_bcd_metadata_observed":
					kind, want = "asr_bcd_metadata_and_files_candidate", true
				case "asr_volume_observed":
					if volumes[c.ASRVolumeGUID] {
						kind, want = "asr_critical_volume_metadata_candidate", true
						if c.Selectable {
							holdSelection("asr_critical_volume_selectability_requires_review")
						}
					} else {
						kind = "asr_noncritical_volume_held"
						holdSelection("asr_noncritical_volume_scope_review_required")
					}
				case "asr_disk_observed":
					if c.ASRDiskNumber == nil {
						return out, fmt.Errorf("missing ASR disk identity")
					}
					kind, want = "asr_critical_disk_metadata_candidate", true
					if !disks[*c.ASRDiskNumber] {
						kind = "asr_other_disk_metadata_candidate"
						blockers["asr_other_disk_restore_exclusion_review_required"] = true
					}
				default:
					kind = "asr_unknown_component_held"
					holdSelection("asr_component_shape_requires_review")
				}
			default:
				kind, want = "system_state_required_component", true
			}
			requirements[c.Ref], wanted[c.Ref] = kind, want
			if want {
				required = append(required, c.Ref)
			}
		}
		components, err := ad.ClassifyVSSWriterComponentSelection(w, required)
		if err != nil {
			return out, fmt.Errorf("scope writer %s: %w", w.WriterID, err)
		}
		if isSystem && len(required) == 0 {
			holdSelection("system_state_writer_without_candidate_components")
		}
		if len(required) > 0 {
			participant[w.InstanceID] = true
			if w.Details.UserProcedurePresent {
				blockers["system_state_writer_restore_procedure_requires_review"] = true
			}
		}
		for j, c := range components {
			original := observed.Components[j]
			if c.Ref != original.Ref {
				return out, fmt.Errorf("scope component identity mismatch")
			}
			row := ADSystemStateScopeComponent{ADComponentCandidate: c,
				Requirement: requirements[c.Ref], CandidateWanted: wanted[c.Ref], FlagRequired: original.FlagRequired}
			out.Components = append(out.Components, row)
			out.ComponentCounts[c.Inclusion]++
			out.ComponentCounts[row.Requirement]++
			selected[c.Ref] = c.Inclusion != "not_selected"
			if selected[c.Ref] && !row.CandidateWanted {
				out.ComponentCounts["unrequested_inclusions"]++
				holdSelection("system_state_component_selection_scope_conflict")
			}
			if row.CandidateWanted && !selected[c.Ref] {
				return out, fmt.Errorf("candidate component missing from closure")
			}
		}
	}
	edges, err := ad.ResolveVSSDependencies(inventory)
	if err != nil {
		return out, err
	}
	for _, edge := range edges {
		if !selected[edge.From] {
			continue
		}
		row := ADSystemStateScopeDependency{VSSDependencyEdge: edge, ScopeState: "candidate_target_in_scope"}
		if edge.State != "unique_target_observed" || edge.Target == nil {
			row.ScopeState = "target_unresolved"
			holdSelection("system_state_candidate_dependencies_unresolved")
		} else if !wanted[*edge.Target] || !selected[*edge.Target] {
			row.ScopeState = "target_outside_candidate_scope"
			holdSelection("system_state_candidate_dependencies_outside_scope")
		}
		out.Dependencies = append(out.Dependencies, row)
	}
	// Neither missing live exclusions nor backup-mask bits establish file
	// absence from a future snapshot.
	bcdPaths := map[string]bool{}
	for i, d := range filePlan.Declarations {
		row := ADSystemStateScopeDeclaration{Index: i, MaskState: "not_evaluated"}
		switch d.Role {
		case "required_component":
			row.Disposition = "ordinary_file_scope_candidate"
			if d.Component == nil || !selected[*d.Component] || !wanted[*d.Component] {
				row.Disposition = "component_file_scope_held"
				blockers["system_state_component_file_scope_held"] = true
			}
		case "writer_include_review":
			row.Disposition = "writer_include_scope_review"
			if !participant[d.InstanceID] {
				blockers["system_state_writer_include_scope_held"] = true
				row.Disposition = "writer_include_scope_held"
			}
		case "flag_excluded_component":
			row.Disposition = "flag_excluded_component_files_held"
		case "asr_metadata":
			row.Disposition = "asr_metadata_only_held"
			if d.Component != nil && requirements[*d.Component] == "asr_bcd_metadata_and_files_candidate" {
				row.Disposition = "bcd_payload_scope_review"
				bcdPaths[d.Set.Path] = true
				if len(bcdPaths) > 256 {
					return out, fmt.Errorf("BCD root observation limit exceeded")
				}
				if d.Set.Kind != "file" || (d.Set.Filespec != "*" && d.Set.Filespec != "*.*") ||
					d.Set.AlternateLocation != "" {
					blockers["asr_bcd_file_declaration_requires_review"] = true
				}
			}
		case "writer_exclusion", "snapshot_exclusion":
			row.Disposition = d.Role + "_matching_unverified"
		case "restore_mapping":
			row.Disposition = "restore_mapping_held"
		default:
			return out, fmt.Errorf("unrecognized system-state file declaration role")
		}
		switch row.Disposition {
		case "ordinary_file_scope_candidate", "writer_include_scope_review", "bcd_payload_scope_review":
			interpretADSystemStateFullMask(&row, d.Set.BackupTypeMask)
			if row.MaskState != "full_backup_mask_observed" {
				blockers["system_state_candidate_backup_mask_requires_review"] = true
			}
		}
		out.Declarations = append(out.Declarations, row)
		out.DeclarationCounts[row.Disposition]++
	}
	// BCD file payload is distinct from ASR component metadata. Observe
	// only declared root metadata; never traverse or fall back to live data.
	if len(bcdPaths) == 0 {
		blockers["asr_bcd_file_scope_not_observed"] = true
	}
	paths := make([]string, 0, len(bcdPaths))
	for path := range bcdPaths {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		root := observeSystemStateFileRoot(path, ADSystemStateFileRoot{Source: true}, expand, resolve)
		root.CriticalVolumeState = "unresolved"
		if root.State == "root_volume_observed" {
			root.CriticalVolumeState = "not_in_observed_critical_volumes"
			if volumes[root.VolumeGUID] {
				root.CriticalVolumeState = "observed_critical_volume"
			}
		}
		if root.CriticalVolumeState != "observed_critical_volume" {
			blockers["asr_bcd_root_critical_volume_unverified"] = true
		}
		out.BCDRoots = append(out.BCDRoots, root)
	}
	for b := range blockers {
		out.Blockers = append(out.Blockers, b)
	}
	sort.Strings(out.Blockers)
	return out, nil
}

// VSS_FILE_SPEC_BACKUP_TYPE FULL bits are observations only, not a policy to
// skip unmarked files, select a backup type, or read files live.
// https://learn.microsoft.com/windows/win32/api/vswriter/ne-vswriter-vss_file_spec_backup_type
func interpretADSystemStateFullMask(row *ADSystemStateScopeDeclaration, mask *uint32) {
	if mask == nil {
		row.MaskState = "backup_mask_unavailable"
		return
	}
	row.FullBackupRequired = *mask & 0x1 != 0
	row.FullSnapshotRequired = *mask & 0x100 != 0
	row.CreatedDuringBackup = *mask & 0x10000 != 0
	row.MaskState = "full_backup_mask_observed"
	if *mask & ^uint32(0x10f0f) != 0 {
		row.MaskState = "unknown_backup_mask_bits_held"
	}
}
