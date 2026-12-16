// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"sort"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADSystemStateVolumePreflight describes only capability of the exact WSB
// critical set, not an executable snapshot source list or capture authority.
type ADSystemStateVolumePreflight struct {
	CriticalVolumePlan    ADSystemStateCriticalVolumePlan      `json:"critical_volume_plan"`
	Volumes               []ADCriticalVolumeCaptureRequirement `json:"volumes"`
	ProviderScope         string                               `json:"provider_scope"`
	ProviderSelection     string                               `json:"provider_selection"`
	VolumesProbed         int                                  `json:"volumes_probed"`
	SupportedVolumes      int                                  `json:"supported_volumes"`
	UnsupportedVolumes    int                                  `json:"unsupported_volumes"`
	UnavailableVolumes    int                                  `json:"unavailable_volumes"`
	HeldVolumes           int                                  `json:"held_volumes"`
	CriticalSetCapability string                               `json:"critical_set_capability"`
	CapturePathState      string                               `json:"capture_path_state"`
	State                 string                               `json:"state"`
	CoverageState         string                               `json:"coverage_state"`
	CaptureState          string                               `json:"capture_state"`
	AuthorizationState    string                               `json:"authorization_state"`
	Blockers              []string                             `json:"blockers"`
}

// ADCriticalVolumeCaptureRequirement accounts for every WSB critical volume,
// including volumes lacking ordinary file roots or eligible probe identities.
type ADCriticalVolumeCaptureRequirement struct {
	VolumeGUID         string                          `json:"volume_guid"`
	IdentityState      string                          `json:"identity_state"`
	CaptureRequirement string                          `json:"capture_requirement"`
	SupportState       string                          `json:"support_state"`
	Support            *ad.VSSVolumeSupportObservation `json:"support,omitempty"`
	CapturePathState   string                          `json:"capture_path_state"`
}

// InspectADSystemStateVolumePreflight builds the existing native critical
// inventory once and queries VSS support within the same initialized COM
// requester. The live observations are sequential, not a snapshot.
func InspectADSystemStateVolumePreflight() (ADSystemStateVolumePreflight, error) {
	var plan ADSystemStateCriticalVolumePlan
	support, err := ad.DiscoverVSSComponentsWithVolumeSupport(func(inventory ad.VSSInventory) ([]string, error) {
		var err error
		plan, err = inspectADSystemStateCriticalVolumePlan(inventory)
		if err != nil {
			return nil, err
		}
		return criticalVolumeSupportSources(plan)
	})
	if err != nil {
		return ADSystemStateVolumePreflight{}, err
	}
	return buildADSystemStateVolumePreflight(plan, support)
}

// criticalVolumeSupportSources restricts native capability queries to unique
// canonical WSB identities with matching ASR volume/disk and physical extent.
// It does not derive additional sources from all ASR disks or file roots.
// Limit the review set to the existing requester's 64-volume bound.
func criticalVolumeSupportSources(plan ADSystemStateCriticalVolumePlan) ([]string, error) {
	if len(plan.Volumes) == 0 || len(plan.Volumes) > 64 ||
		len(plan.Volumes) != len(plan.SystemState.CriticalVolumes) {
		return nil, fmt.Errorf("invalid critical volume support inventory size")
	}
	critical := make(map[string]ADSystemStateCriticalVolume, len(plan.Volumes))
	for _, v := range plan.SystemState.CriticalVolumes {
		g, err := guidRoot(v.VolumeGUID)
		_, duplicate := critical[v.VolumeGUID]
		if err != nil || g != v.VolumeGUID || len(g) != 49 || duplicate {
			return nil, fmt.Errorf("invalid or duplicate WSB volume identity")
		}
		critical[v.VolumeGUID] = v
	}
	sources := []string{}
	seen := map[string]bool{}
	extents := map[ADCriticalVolumeExtent]bool{}
	for _, row := range plan.Volumes {
		v, ok := critical[row.VolumeGUID]
		if !ok || seen[row.VolumeGUID] || v != row.ADSystemStateCriticalVolume {
			return nil, fmt.Errorf("critical volume support identity mismatch")
		}
		seen[row.VolumeGUID] = true
		if !row.ASRVolumeRequiredMatch || !row.ASRDiskRequiredMatch ||
			row.ExtentState != "single_extent_disk_identity_matched" ||
			row.PartitionState != "partition_extent_identity_matched" ||
			row.Extent == nil || row.Partition == nil ||
			row.Extent.DiskNumber != row.DiskNumber ||
			row.Extent.StartingOffset != row.Partition.StartingOffset ||
			row.Extent.LengthBytes != row.Partition.LengthBytes ||
			!validADPartitionRange(row.Extent.StartingOffset, row.Extent.LengthBytes) {
			continue
		}
		if extents[*row.Extent] {
			return nil, fmt.Errorf("duplicate eligible critical volume extent")
		}
		extents[*row.Extent] = true
		sources = append(sources, row.VolumeGUID)
	}
	sort.Strings(sources)
	return sources, nil
}

// buildADSystemStateVolumePreflight requires exact one-to-one probe results
// for eligible sources. A missing, duplicate, or additional result fails
// the review rather than accidentally treating an unprobed root as supported.
func buildADSystemStateVolumePreflight(plan ADSystemStateCriticalVolumePlan, observations []ad.VSSVolumeSupportObservation) (ADSystemStateVolumePreflight, error) {
	out := ADSystemStateVolumePreflight{
		CriticalVolumePlan: plan, Volumes: []ADCriticalVolumeCaptureRequirement{},
		ProviderScope: "any_provider_guid_null_default_backup_context",
		ProviderSelection: "not_performed",
		CriticalSetCapability: "critical_set_vss_capability_not_established",
		CapturePathState: "not_established", State: "system_state_volume_preflight_review_required",
		CoverageState: "not_established", CaptureState: "not_performed", AuthorizationState: "not_performed",
	}
	sources, err := criticalVolumeSupportSources(plan)
	if err != nil {
		return out, err
	}
	expected := map[string]bool{}
	for _, volume := range sources {
		expected[volume] = true
	}
	if len(observations) != len(expected) {
		return out, fmt.Errorf("critical volume support result count mismatch")
	}
	byVolume := map[string]ad.VSSVolumeSupportObservation{}
	for _, observation := range observations {
		_, duplicate := byVolume[observation.VolumeGUID]
		if !expected[observation.VolumeGUID] || duplicate {
			return out, fmt.Errorf("unexpected or duplicate volume support result")
		}
		// Ensure only a documented successful native result is promoted.
		switch observation.State {
		case ad.VSSVolumeSupportObserved, ad.VSSVolumeSupportUnsupported:
			if observation.HRESULT == nil || *observation.HRESULT != 0 {
				return out, fmt.Errorf("inconsistent successful volume support result")
			}
		case ad.VSSVolumeSupportFailed:
			if observation.HRESULT == nil || *observation.HRESULT == 0 {
				return out, fmt.Errorf("inconsistent failed volume support result")
			}
		case ad.VSSVolumeSupportInvalid:
			// Malformed native result remains held for review.
		default:
			return out, fmt.Errorf("unknown volume support result state")
		}
		byVolume[observation.VolumeGUID] = observation
	}
	blockers := map[string]bool{
		"critical_volume_capture_path_not_established": true,
		"critical_volume_snapshot_set_not_established": true,
	}
	for _, b := range plan.Blockers {
		blockers[b] = true
	}
	for _, volume := range plan.Volumes {
		row := ADCriticalVolumeCaptureRequirement{
			VolumeGUID: volume.VolumeGUID, IdentityState: "critical_volume_identity_review_required",
			CaptureRequirement: "ordinary_file_selection_and_critical_volume_coverage_required",
			SupportState: "not_queried_identity_held", CapturePathState: "not_established",
		}
		if volume.SourceRootCount == 0 {
			row.CaptureRequirement = "critical_volume_coverage_outside_ordinary_source_roots_required"
		}
		if observation, ok := byVolume[volume.VolumeGUID]; ok {
			row.IdentityState = "wsb_asr_partition_identity_correlated"
			row.Support = &observation
			row.SupportState = observation.State
			out.VolumesProbed++
			switch observation.State {
			case ad.VSSVolumeSupportObserved:
				out.SupportedVolumes++
			case ad.VSSVolumeSupportUnsupported:
				out.UnsupportedVolumes++
				blockers["critical_volume_vss_provider_support_not_observed"] = true
			default:
				out.UnavailableVolumes++
				blockers["critical_volume_vss_support_query_requires_review"] = true
			}
		} else {
			out.HeldVolumes++
			blockers["critical_volume_vss_probe_identity_held"] = true
		}
		out.Volumes = append(out.Volumes, row)
	}
	if out.SupportedVolumes == len(plan.Volumes) {
		out.CriticalSetCapability = "all_critical_volumes_vss_support_observed_snapshot_set_unverified"
	} else {
		blockers["critical_volume_vss_set_capability_not_established"] = true
	}
	for b := range blockers {
		out.Blockers = append(out.Blockers, b)
	}
	sort.Strings(out.Blockers)
	return out, nil
}
