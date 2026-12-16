// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// Windows SDK vswriter.h: system-state usage and component exclusion flags.
// https://learn.microsoft.com/windows/win32/vss/locating-additional-system-files
// https://learn.microsoft.com/windows/win32/api/vswriter/ne-vswriter-vss_component_flags
const (
	systemStateBootableUsage = 1
	systemStateServiceUsage  = 2
	notSystemStateFlag       = 4
	knownVSSComponentFlags   = 7
	systemWriterClass       = "e8132975-6f93-4464-a53e-1050253ae220"
	asrWriterClass          = "be000cbe-11fe-4426-9c58-531aa6355fc4"
)

// ADSystemStatePlan is an observation-only gap report. Required-by-flag
// counts are not an executable VSS selection, nor are they proof of
// capture, ASR eligibility, backup completion or recovery authority.
type ADSystemStatePlan struct {
	Host                         ad.Identity                   `json:"host"`
	WriterObservedUTC            time.Time                     `json:"writer_observed_utc"`
	CriticalVolumeObservedUTC    time.Time                     `json:"critical_volume_observed_utc"`
	WritersObserved              int                           `json:"writers_observed"`
	SystemStateWriters           int                           `json:"system_state_writers"`
	ADCoreCandidateWriters       int                           `json:"ad_core_candidate_writers"`
	AdditionalSystemStateWriters int                           `json:"additional_system_state_writers"`
	FlagRequiredComponents       int                           `json:"flag_required_components"`
	FlagExcludedComponents       int                           `json:"flag_excluded_components"`
	Writers                      []ADSystemStateWriter          `json:"writers"`
	CriticalVolumes              []ADSystemStateCriticalVolume  `json:"critical_volumes"`
	ASRVolumesObserved           int                           `json:"asr_volumes_observed"`
	ASRDisksObserved             int                           `json:"asr_disks_observed"`
	ASRCriticalVolumeMatches     int                           `json:"asr_critical_volume_matches"`
	ASRCriticalDiskMatches       int                           `json:"asr_critical_disk_matches"`
	RequiredDependencyEdges      int                           `json:"required_dependency_edges"`
	UnresolvedDependencyEdges    int                           `json:"unresolved_dependency_edges"`
	OutsideRequiredDependencies  int                           `json:"outside_required_dependencies"`
	ADCoreSelectionState         string                        `json:"ad_core_selection_state"`
	Blockers                     []string                      `json:"blockers"`
	State                        string                        `json:"state"`
	CoverageState                string                        `json:"coverage_state"`
	CaptureState                 string                        `json:"capture_state"`
	AuthorizationState           string                        `json:"authorization_state"`
}

// ADSystemStateWriter preserves the native class and instance identity.
// CoreCandidate is a live comparison to the existing policy, not evidence
// that a historical package contains this writer.
type ADSystemStateWriter struct {
	Name             string                   `json:"name"`
	WriterID         string                   `json:"writer_id"`
	InstanceID       string                   `json:"instance_id"`
	Usage            uint32                   `json:"usage"`
	UsageState       string                   `json:"usage_state"`
	CoreCandidate    bool                     `json:"core_candidate"`
	IncludeFileSets  int                      `json:"include_file_sets"`
	ExcludeFileSets  int                      `json:"exclude_file_sets"`
	Components       []ADSystemStateComponent `json:"components"`
}

// ADSystemStateComponent records declarations, not actual file data.
type ADSystemStateComponent struct {
	Ref           ad.VSSComponentRef `json:"ref"`
	Type          uint32             `json:"type"`
	Flags         uint32             `json:"flags"`
	Selectable    bool               `json:"selectable"`
	FlagRequired  bool               `json:"flag_required"`
	Disposition   string             `json:"disposition"`
	FileSets      int                `json:"file_sets"`
	Dependencies  int                `json:"dependencies"`
	ASRVolumeGUID string             `json:"asr_volume_guid,omitempty"`
	ASRDiskNumber *uint32            `json:"asr_disk_number,omitempty"`
}

// ADSystemStateCriticalVolume reports WSB identity and native single-disk
// extent correlation. A match is metadata agreement only.
type ADSystemStateCriticalVolume struct {
	VolumeGUID             string `json:"volume_guid"`
	DiskNumber             uint32 `json:"disk_number"`
	ASRVolumeRequiredMatch bool   `json:"asr_volume_required_match"`
	ASRDiskRequiredMatch   bool   `json:"asr_disk_required_match"`
}

// InspectADSystemStatePlan is a separate read-only command. Reuse the
// existing local VSS Identify discovery and bounded WSB provider (which
// validates native disk extents). The two observations are not atomic.
// This path does not call AddComponent, PrepareForBackup, snapshot,
// admission, capture, restore or any destination-writing code.
func InspectADSystemStatePlan() (ADSystemStatePlan, error) {
	inventory, err := ad.DiscoverVSSComponents()
	if err != nil {
		return ADSystemStatePlan{}, err
	}
	critical, err := providerCriticalVolumes()
	if err != nil {
		return ADSystemStatePlan{}, err
	}
	return buildADSystemStatePlan(inventory, critical, time.Now().UTC())
}

func buildADSystemStatePlan(inventory ad.VSSInventory, critical []Target, criticalUTC time.Time) (ADSystemStatePlan, error) {
	out := ADSystemStatePlan{
		Host: inventory.Host, WriterObservedUTC: inventory.ObservedUTC,
		CriticalVolumeObservedUTC: criticalUTC,
		State: "system_state_plan_review_required", CoverageState: "not_established",
		CaptureState: "not_performed", AuthorizationState: "not_performed",
		Writers: []ADSystemStateWriter{}, CriticalVolumes: []ADSystemStateCriticalVolume{},
	}
	// ResolveVSSDependencies bounds the inventory, verifies instance and
	// component identity/counts, and refuses malformed dependency records.
	edges, err := ad.ResolveVSSDependencies(inventory)
	if err != nil {
		return out, err
	}
	core, err := ad.SelectADWriterCandidates(inventory)
	if err != nil {
		return out, err
	}
	if len(critical) == 0 || len(critical) > 256 || inventory.ObservedUTC.IsZero() || criticalUTC.IsZero() {
		return out, fmt.Errorf("missing or invalid system-state observation")
	}
	out.ADCoreSelectionState = core.State
	out.WritersObserved = len(inventory.Writers)
	out.ADCoreCandidateWriters = len(core.Writers)
	coreInstances := map[string]bool{}
	for _, w := range core.Writers {
		coreInstances[strings.ToLower(w.InstanceID)] = true
	}
	blockers := map[string]bool{
		"system_state_payload_coverage_not_established": true,
		"critical_volume_capture_not_established": true,
		"asr_recovery_behavior_unverified": true,
		"system_state_restore_compatibility_unverified": true,
		"system_state_file_selection_and_exclusions_unverified": true,
		"explicit_system_state_special_files_require_review": true,
	}
	if len(core.Blockers) != 0 {
		blockers["ad_core_selection_requires_review"] = true
	}
	asrVolumes := map[string]bool{}
	asrDisks := map[uint32]bool{}
	var asrRoot, asrBCD, systemCount, asrCount, systemClassCount, asrClassCount, systemRequired int
	required := map[ad.VSSComponentRef]bool{}
	stateClasses := map[string]int{}
	for _, w := range inventory.Writers {
		class := strings.ToLower(w.WriterID)
		isASR, isSystem := class == asrWriterClass, class == systemWriterClass
		systemUsage := w.Usage == systemStateBootableUsage || w.Usage == systemStateServiceUsage
		row := ADSystemStateWriter{
			Name: w.Name, WriterID: w.WriterID, InstanceID: w.InstanceID,
			Usage: w.Usage, CoreCandidate: coreInstances[strings.ToLower(w.InstanceID)],
			IncludeFileSets: len(w.Details.IncludeFileSets), ExcludeFileSets: len(w.Details.ExcludeFileSets),
			Components: []ADSystemStateComponent{},
		}
		switch {
		case systemUsage:
			row.UsageState = "system_state_writer_observed"
			out.SystemStateWriters++
			stateClasses[class]++
			if !row.CoreCandidate {
				out.AdditionalSystemStateWriters++
			}
			if len(w.Details.Components) == 0 && row.IncludeFileSets == 0 {
				blockers["system_state_writer_has_no_observed_declarations"] = true
			}
		case w.Usage == 3 || w.Usage == 4:
			row.UsageState = "not_system_state_usage"
		default:
			row.UsageState = "writer_usage_requires_review"
			blockers["writer_usage_requires_review"] = true
		}
		if isSystem {
			systemClassCount++
			if systemUsage {
				systemCount++
			}
		}
		if isASR {
			asrClassCount++
			if systemUsage {
				asrCount++
			}
		}
		for _, c := range w.Details.Components {
			if c.Type != 1 && c.Type != 2 {
				return out, fmt.Errorf("invalid observed component type")
			}
			ref := ad.VSSComponentRef{WriterID: w.WriterID, InstanceID: w.InstanceID, LogicalPath: c.LogicalPath, Name: c.Name}
			r := ADSystemStateComponent{
				Ref: ref, Type: c.Type, Flags: c.Flags, Selectable: c.Selectable,
				FileSets: len(c.FileSets), Dependencies: len(c.Dependencies),
				FlagRequired: systemUsage && c.Flags&notSystemStateFlag == 0,
			}
			switch {
			case !systemUsage:
				r.Disposition = "writer_usage_not_classified_as_system_state"
			case !r.FlagRequired:
				r.Disposition = "flag_excluded_from_system_state"
				out.FlagExcludedComponents++
			case r.FileSets == 0:
				r.Disposition = "required_component_without_file_sets_review"
				out.FlagRequiredComponents++
			default:
				r.Disposition = "required_file_declarations_review"
				out.FlagRequiredComponents++
			}
			if systemUsage && c.Flags&^uint32(knownVSSComponentFlags) != 0 {
				blockers["system_state_component_flags_require_review"] = true
			}
			required[ref] = r.FlagRequired
			if isSystem && r.FlagRequired {
				systemRequired++
			}
			if isASR && systemUsage {
				// ASR metadata is never interpreted as ordinary files or
				// a list of disks authorized for capture/reformat.
				kind, volume, disk := classifyADASRComponent(c)
				r.Disposition, r.ASRVolumeGUID, r.ASRDiskNumber = kind, volume, disk
				switch kind {
				case "asr_volume_observed":
					if _, exists := asrVolumes[volume]; exists {
						return out, fmt.Errorf("duplicate ASR volume identity")
					}
					asrVolumes[volume] = r.FlagRequired
				case "asr_disk_observed":
					if _, exists := asrDisks[*disk]; exists {
						return out, fmt.Errorf("duplicate ASR disk identity")
					}
					asrDisks[*disk] = r.FlagRequired
				case "asr_recovery_metadata_observed":
					if r.FlagRequired {
						asrRoot++
					}
				case "asr_bcd_metadata_observed":
					if r.FlagRequired {
						asrBCD++
					}
				default:
					blockers["asr_component_shape_requires_review"] = true
				}
			} else if r.FlagRequired && r.FileSets == 0 {
				blockers["required_component_without_file_sets_review"] = true
			}
			row.Components = append(row.Components, r)
		}
		out.Writers = append(out.Writers, row)
	}
	for _, count := range stateClasses {
		if count != 1 {
			blockers["multiple_system_state_writer_instances_require_review"] = true
		}
	}
	if systemRequired == 0 {
		blockers["system_writer_required_components_not_observed"] = true
	}
	if systemClassCount != 1 || systemCount != 1 {
		blockers["system_writer_identity_or_usage_requires_review"] = true
	}
	if asrClassCount != 1 || asrCount != 1 || asrRoot != 1 || asrBCD != 1 {
		blockers["asr_required_metadata_requires_review"] = true
	}
	if out.AdditionalSystemStateWriters != 0 {
		blockers["system_state_writers_outside_ad_core_candidate"] = true
	}
	for _, e := range edges {
		if !required[e.From] {
			continue
		}
		out.RequiredDependencyEdges++
		if e.State != "unique_target_observed" || e.Target == nil {
			out.UnresolvedDependencyEdges++
			blockers["system_state_dependencies_unresolved"] = true
		} else if !required[*e.Target] {
			out.OutsideRequiredDependencies++
			blockers["system_state_dependencies_outside_flag_required_set"] = true
		}
	}
	out.ASRVolumesObserved, out.ASRDisksObserved = len(asrVolumes), len(asrDisks)
	seen := map[string]bool{}
	matchedDisks := map[uint32]bool{}
	for _, v := range critical {
		g, err := guidRoot(v.VolumeGUID)
		if err != nil || len(v.VolumeGUID) != 49 || seen[g] {
			return out, fmt.Errorf("invalid or duplicate critical volume identity")
		}
		seen[g] = true
		row := ADSystemStateCriticalVolume{
			VolumeGUID: g, DiskNumber: v.DiskNumber,
			ASRVolumeRequiredMatch: asrVolumes[g], ASRDiskRequiredMatch: asrDisks[v.DiskNumber],
		}
		if row.ASRVolumeRequiredMatch {
			out.ASRCriticalVolumeMatches++
		} else {
			blockers["critical_volume_asr_correlation_requires_review"] = true
		}
		if row.ASRDiskRequiredMatch {
			matchedDisks[v.DiskNumber] = true
		} else {
			blockers["critical_disk_asr_correlation_requires_review"] = true
		}
		out.CriticalVolumes = append(out.CriticalVolumes, row)
	}
	out.ASRCriticalDiskMatches = len(matchedDisks)
	sort.Slice(out.CriticalVolumes, func(i, j int) bool {
		return out.CriticalVolumes[i].VolumeGUID < out.CriticalVolumes[j].VolumeGUID
	})
	for b := range blockers {
		out.Blockers = append(out.Blockers, b)
	}
	sort.Strings(out.Blockers)
	return out, nil
}

// classifyADASRComponent recognizes the observed Server 2016 logical
// paths and names only. Unknown shapes remain explicitly unclassified.
// Microsoft describes the ASR component classes and disk extent rules:
// https://learn.microsoft.com/windows/win32/vss/using-vss-automated-system-recovery-for-disaster-recovery
func classifyADASRComponent(c ad.VSSComponentObservation) (kind, volume string, disk *uint32) {
	switch {
	case strings.EqualFold(c.LogicalPath, "ASR") && strings.EqualFold(c.Name, "ASR"):
		return "asr_recovery_metadata_observed", "", nil
	case strings.EqualFold(c.LogicalPath, "BCD") && strings.EqualFold(c.Name, "BCD"):
		return "asr_bcd_metadata_observed", "", nil
	case strings.EqualFold(c.LogicalPath, "Volumes"):
		root := `\\?\` + c.Name + `\`
		if g, err := guidRoot(root); err == nil && len(root) == 49 {
			return "asr_volume_observed", g, nil
		}
	case strings.EqualFold(c.LogicalPath, "Disks"):
		name := strings.ToLower(c.Name)
		if strings.HasPrefix(name, "harddisk") {
			decimal := strings.TrimPrefix(name, "harddisk")
			if n, err := strconv.ParseUint(decimal, 10, 32); err == nil && strconv.FormatUint(n, 10) == decimal {
				number := uint32(n)
				return "asr_disk_observed", "", &number
			}
		}
	}
	return "asr_component_shape_requires_review", "", nil
}
