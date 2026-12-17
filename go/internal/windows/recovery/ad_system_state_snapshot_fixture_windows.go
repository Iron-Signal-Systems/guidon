// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"syscall"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADSystemStateSnapshotFixture is lab evidence, not an admission or
// capture result. All system-state coverage blockers remain in the plan.
type ADSystemStateSnapshotFixture struct {
	State string `json:"state"`
	Host string `json:"host"`
	OwnershipState string `json:"ownership_state"`
	Plan *ADSystemStateCriticalVolumePlan `json:"critical_volume_plan,omitempty"`
	Fixture *ad.ADNoWriterSnapshotFixtureResult `json:"fixture,omitempty"`
}

// RunADSystemStateSnapshotFixture requires operator-reviewed exact host
// and two volume GUIDs. Reuse the cooperative Guidon host capture mutex
// with the actual interactive token SID; refuse a conflicting owner.
// This is not a worker admission or a signed capture authorization.
func RunADSystemStateSnapshotFixture(expectedHost string, expectedVolumes []string, recordIDs func([]ad.ADCopySnapshot) error) (out ADSystemStateSnapshotFixture, err error) {
	out.State = "fixture_not_passed"
	out.OwnershipState = "not_acquired"
	if expectedHost == "" || recordIDs == nil {
		return out, fmt.Errorf("explicit lab host and identity evidence required")
	}
	expected, err := validateADFixtureExpectedVolumes(expectedVolumes)
	if err != nil {
		return out, err
	}
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return out, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return out, err
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return out, err
	}
	service, err := hasServiceGroup(token)
	if err != nil {
		return out, err
	}
	if service {
		return out, fmt.Errorf("interactive lab operator required")
	}
	lock, err := acquireSharedCaptureLock(sid)
	if err != nil {
		return out, err
	}
	out.OwnershipState = "cooperative_capture_lock_acquired"
	defer func() {
		closeErr := lock.close()
		err = errors.Join(err, closeErr)
		if closeErr == nil {
			out.OwnershipState = "cooperative_capture_lock_released"
		} else {
			out.OwnershipState = "cooperative_capture_lock_release_failed"
			out.State = "fixture_not_passed"
		}
	}()
	result, err := ad.RunADNoWriterSnapshotFixture(func(inventory ad.VSSInventory) ([]string, error) {
		out.Host = inventory.Host.Hostname
		if !strings.EqualFold(expectedHost, out.Host) {
			return nil, fmt.Errorf("lab host identity mismatch")
		}
		plan, err := inspectADSystemStateCriticalVolumePlan(inventory)
		if err != nil {
			return nil, err
		}
		out.Plan = &plan
		return reviewADFixtureCriticalVolumes(plan, expected)
	}, recordIDs)
	out.Fixture = &result
	if err != nil {
		return out, err
	}
	if result.State != "no_writer_snapshot_set_fixture_pass" {
		return out, fmt.Errorf("no-writer fixture lifecycle incomplete")
	}
	out.State = result.State
	return out, nil
}

func validateADFixtureExpectedVolumes(volumes []string) ([]string, error) {
	if len(volumes) != 2 {
		return nil, fmt.Errorf("exactly two reviewed critical GUID roots required")
	}
	out := append([]string{}, volumes...)
	sort.Strings(out)
	for i, volume := range out {
		g, err := guidRoot(volume)
		if err != nil || g != volume || len(g) != 49 || (i > 0 && volume == out[i-1]) {
			return nil, fmt.Errorf("invalid or duplicate reviewed critical GUID root")
		}
	}
	return out, nil
}

// Do not silently substitute a subset, expand to other critical volumes,
// or accept an OS volume outside the independently observed critical set.
func reviewADFixtureCriticalVolumes(plan ADSystemStateCriticalVolumePlan, expected []string) ([]string, error) {
	sources, err := criticalVolumeSupportSources(plan)
	if err != nil {
		return nil, err
	}
	if len(plan.Volumes) != 2 || len(sources) != 2 || len(expected) != 2 ||
		plan.OSVolumeState != "os_volume_in_critical_inventory" ||
		plan.PartitionIdentityMatches != 2 || plan.UnresolvedSourceRoots != 0 ||
		len(plan.SourceVolumesOutsideCritical) != 0 ||
		sources[0] != expected[0] || sources[1] != expected[1] {
		return nil, fmt.Errorf("live critical identities do not match exact reviewed lab set")
	}
	return sources, nil
}
