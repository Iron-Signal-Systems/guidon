// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"slices"
	"testing"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func adVolumePreflightFixture(t *testing.T) ADSystemStateCriticalVolumePlan {
	t.Helper()
	files, os := adCriticalPlanFixture(t)
	plan, err := buildADSystemStateCriticalVolumePlan(files, os, adCriticalFixtureMetadata,
		adCriticalFixtureExtent, func(disk uint32) (ADCriticalDiskLayout, error) {
			b := adTestDiskLayoutMBR()
			return decodeADCriticalDiskLayout(disk, b, uint32(len(b)))
		})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func adVolumeSupportFixture(volume, state string, hr uint32) ad.VSSVolumeSupportObservation {
	return ad.VSSVolumeSupportObservation{VolumeGUID: volume, State: state, HRESULT: &hr}
}

func TestADSystemStateVolumePreflight(t *testing.T) {
	plan := adVolumePreflightFixture(t)
	sources, err := criticalVolumeSupportSources(plan)
	if err != nil || len(sources) != 2 || !slices.Contains(sources, systemPlanOS) ||
		!slices.Contains(sources, systemPlanReserved) {
		t.Fatalf("both exact critical GUIDs required: %v %v", sources, err)
	}
	// Return the results in a different order; coverage must be reconciled
	// by the exact GUID rather than array position or drive letter.
	out, err := buildADSystemStateVolumePreflight(plan, []ad.VSSVolumeSupportObservation{
		adVolumeSupportFixture(sources[1], ad.VSSVolumeSupportObserved, 0),
		adVolumeSupportFixture(sources[0], ad.VSSVolumeSupportObserved, 0),
	})
	if err != nil || out.VolumesProbed != 2 || out.SupportedVolumes != 2 ||
		out.UnsupportedVolumes != 0 || out.UnavailableVolumes != 0 || out.HeldVolumes != 0 ||
		out.CriticalSetCapability != "all_critical_volumes_vss_support_observed_snapshot_set_unverified" ||
		out.ProviderSelection != "not_performed" || out.CapturePathState != "not_established" ||
		out.CaptureState != "not_performed" || out.CoverageState != "not_established" ||
		out.AuthorizationState != "not_performed" {
		t.Fatalf("capability or authorization mismatch: %+v %v", out, err)
	}
	for _, blocker := range append(append([]string{}, plan.Blockers...),
		"critical_volume_capture_path_not_established", "critical_volume_snapshot_set_not_established") {
		if !slices.Contains(out.Blockers, blocker) {
			t.Fatalf("existing review blocker lost: %s", blocker)
		}
	}
	for _, row := range out.Volumes {
		if row.Support == nil || row.Support.VolumeGUID != row.VolumeGUID ||
			row.CapturePathState != "not_established" {
			t.Fatal("support not correlated to the exact critical GUID")
		}
		if row.VolumeGUID == systemPlanReserved &&
			row.CaptureRequirement != "critical_volume_coverage_outside_ordinary_source_roots_required" {
			t.Fatal("unlettered reserved volume coverage gap lost")
		}
	}
	t.Log("CRITICAL_VOLUME_PREFLIGHT_FIXTURE_PASS probed=2 supported=2 reserved_volume_included=true no_snapshot_set=true authorization_not_performed=true")
}

func TestADSystemStateVolumePreflightUnavailable(t *testing.T) {
	plan := adVolumePreflightFixture(t)
	out, err := buildADSystemStateVolumePreflight(plan, []ad.VSSVolumeSupportObservation{
		adVolumeSupportFixture(systemPlanReserved, ad.VSSVolumeSupportUnsupported, 0),
		adVolumeSupportFixture(systemPlanOS, ad.VSSVolumeSupportFailed, 0x80070005),
	})
	if err != nil || out.VolumesProbed != 2 || out.SupportedVolumes != 0 ||
		out.UnsupportedVolumes != 1 || out.UnavailableVolumes != 1 || out.HeldVolumes != 0 ||
		out.CriticalSetCapability != "critical_set_vss_capability_not_established" ||
		!slices.Contains(out.Blockers, "critical_volume_vss_provider_support_not_observed") ||
		!slices.Contains(out.Blockers, "critical_volume_vss_support_query_requires_review") ||
		!slices.Contains(out.Blockers, "critical_volume_vss_set_capability_not_established") ||
		out.CapturePathState != "not_established" {
		t.Fatalf("unsupported or unavailable capability promoted: %+v %v", out, err)
	}
}

func TestADSystemStateVolumePreflightHeld(t *testing.T) {
	plan := adVolumePreflightFixture(t)
	for i := range plan.Volumes {
		if plan.Volumes[i].VolumeGUID == systemPlanReserved {
			plan.Volumes[i].PartitionState = "partition_identity_unestablished"
		}
	}
	sources, err := criticalVolumeSupportSources(plan)
	if err != nil || len(sources) != 1 || sources[0] != systemPlanOS {
		t.Fatalf("unmatched identity reached probe set: %v %v", sources, err)
	}
	out, err := buildADSystemStateVolumePreflight(plan, []ad.VSSVolumeSupportObservation{
		adVolumeSupportFixture(systemPlanOS, ad.VSSVolumeSupportObserved, 0),
	})
	if err != nil || out.HeldVolumes != 1 || out.VolumesProbed != 1 ||
		out.CriticalSetCapability != "critical_set_vss_capability_not_established" ||
		!slices.Contains(out.Blockers, "critical_volume_vss_probe_identity_held") {
		t.Fatalf("held critical volume misreported: %+v %v", out, err)
	}
	for _, row := range out.Volumes {
		if row.VolumeGUID == systemPlanReserved &&
			(row.Support != nil || row.SupportState != "not_queried_identity_held") {
			t.Fatal("held volume has a native capability result")
		}
	}
	// ASR mismatch is a separate hold even with an exact partition.
	plan = adVolumePreflightFixture(t)
	for i := range plan.Volumes {
		plan.Volumes[i].ASRDiskRequiredMatch = false
	}
	for i := range plan.SystemState.CriticalVolumes {
		plan.SystemState.CriticalVolumes[i].ASRDiskRequiredMatch = false
	}
	sources, err = criticalVolumeSupportSources(plan)
	if err != nil || len(sources) != 0 {
		t.Fatalf("ASR mismatch expanded the probe scope: %v %v", sources, err)
	}
	out, err = buildADSystemStateVolumePreflight(plan, nil)
	if err != nil || out.HeldVolumes != 2 || out.VolumesProbed != 0 {
		t.Fatalf("empty eligible set misreported: %+v %v", out, err)
	}
}

func TestADSystemStateVolumePreflightRefusals(t *testing.T) {
	plan := adVolumePreflightFixture(t)
	os := adVolumeSupportFixture(systemPlanOS, ad.VSSVolumeSupportObserved, 0)
	reserved := adVolumeSupportFixture(systemPlanReserved, ad.VSSVolumeSupportObserved, 0)
	failureAsSuccess := adVolumeSupportFixture(systemPlanOS, ad.VSSVolumeSupportObserved, 0x80070005)
	unknown := adVolumeSupportFixture(systemPlanOS, "unknown", 0)
	for _, bad := range [][]ad.VSSVolumeSupportObservation{
		nil, {os}, {os, os}, {os, reserved, reserved},
		{os, adVolumeSupportFixture(`C:\`, ad.VSSVolumeSupportObserved, 0)},
		{failureAsSuccess, reserved}, {unknown, reserved},
	} {
		if _, err := buildADSystemStateVolumePreflight(plan, bad); err == nil {
			t.Fatalf("invalid capability result accepted: %+v", bad)
		}
	}
	// A malformed result is an unavailable observation, not an accepted
	// capability or an implicit fallback to the live volume.
	out, err := buildADSystemStateVolumePreflight(plan, []ad.VSSVolumeSupportObservation{
		os, adVolumeSupportFixture(systemPlanReserved, ad.VSSVolumeSupportInvalid, 0),
	})
	if err != nil || out.UnavailableVolumes != 1 || out.SupportedVolumes != 1 ||
		out.CriticalSetCapability != "critical_set_vss_capability_not_established" {
		t.Fatalf("malformed native result promoted: %+v %v", out, err)
	}
	// WSB inventory and correlated rows cannot be substituted independently.
	plan.Volumes[0].DiskNumber++
	if _, err := criticalVolumeSupportSources(plan); err == nil {
		t.Fatal("mismatched WSB identity accepted")
	}
}
