// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"slices"
	"testing"
)

func TestADSystemStateSnapshotFixtureSources(t *testing.T) {
	plan := adVolumePreflightFixture(t)
	expected, err := validateADFixtureExpectedVolumes([]string{systemPlanOS, systemPlanReserved})
	if err != nil { t.Fatal(err) }
	got, err := reviewADFixtureCriticalVolumes(plan, expected)
	if err != nil || !slices.Equal(got, expected) { t.Fatalf("exact reviewed scope lost: %v %v", got, err) }
	for _, bad := range [][]string{nil, {systemPlanOS}, {systemPlanOS, systemPlanOS}, {systemPlanOS, `C:\`}} {
		if _, err := validateADFixtureExpectedVolumes(bad); err == nil { t.Fatal("invalid expected scope accepted") }
	}
	if _, err := reviewADFixtureCriticalVolumes(plan, []string{expected[0], `\\?\Volume{11111111-1111-4111-8111-111111111111}\`}); err == nil {
		t.Fatal("substituted critical identity accepted")
	}
	plan.Volumes[0].PartitionState = "partition_identity_unestablished"
	if _, err := reviewADFixtureCriticalVolumes(plan, expected); err == nil { t.Fatal("held volume accepted") }
	plan = adVolumePreflightFixture(t)
	plan.UnresolvedSourceRoots = 1
	if _, err := reviewADFixtureCriticalVolumes(plan, expected); err == nil { t.Fatal("unresolved source accepted") }
	plan = adVolumePreflightFixture(t)
	plan.SourceVolumesOutsideCritical = []string{"unexpected"}
	if _, err := reviewADFixtureCriticalVolumes(plan, expected); err == nil { t.Fatal("outside source accepted") }
}
