// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"slices"
	"testing"
)

func adNoWriterTestRecords() ([]string, []ADCopySnapshot, []ADNoWriterSnapshotMember) {
	volumes := []string{
		`\\?\Volume{11111111-1111-4111-8111-111111111111}\`,
		`\\?\Volume{22222222-2222-4222-8222-222222222222}\`,
	}
	ids := []ADCopySnapshot{
		{VolumeGUID: volumes[0], SetID: "33333333-3333-4333-8333-333333333333", SnapshotID: "44444444-4444-4444-8444-444444444444"},
		{VolumeGUID: volumes[1], SetID: "33333333-3333-4333-8333-333333333333", SnapshotID: "55555555-5555-4555-8555-555555555555"},
	}
	members := []ADNoWriterSnapshotMember{}
	for _, id := range ids {
		members = append(members, ADNoWriterSnapshotMember{VolumeGUID: id.VolumeGUID, SetID: id.SetID,
			SnapshotID: id.SnapshotID, ProviderID: "66666666-6666-4666-8666-666666666666",
			Attributes: 0x10 | 0x20000, State: vssSnapshotCreated})
	}
	return volumes, ids, members
}

func TestADNoWriterSnapshotFixtureLifecycle(t *testing.T) {
	for _, tc := range []struct{
		name string
		fail string
		want []string
	}{
		{"success", "", []string{"define", "record", "create", "map", "delete", "release", "verify"}},
		{"partial_definition", "define", []string{"define", "abort", "delete", "release", "verify"}},
		{"evidence_failure", "record", []string{"define", "record", "abort", "delete", "release", "verify"}},
		{"creation_failure", "create", []string{"define", "record", "create", "abort", "delete", "release", "verify"}},
		{"mapping_failure", "map", []string{"define", "record", "create", "map", "delete", "release", "verify"}},
		{"mapping_identity_mismatch", "mismatch", []string{"define", "record", "create", "map", "delete", "release", "verify"}},
		{"deletion_failure", "delete", []string{"define", "record", "create", "map", "delete", "release", "verify"}},
		{"absence_failure", "verify", []string{"define", "record", "create", "map", "delete", "release", "verify"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			volumes, ids, members := adNoWriterTestRecords()
			calls := []string{}
			op := func(name string) error {
				calls = append(calls, name)
				if tc.fail == name { return fmt.Errorf("synthetic %s failure", name) }
				return nil
			}
			ops := adNoWriterFixtureOps{
				define: func(got []string) ([]ADCopySnapshot, error) {
					if !slices.Equal(got, volumes) { t.Fatal("scope expanded") }
					if err := op("define"); err != nil { return ids[:1], err }
					return ids, nil
				},
				create: func() error { return op("create") },
				mappings: func() ([]ADNoWriterSnapshotMember, error) {
					if tc.fail == "mismatch" { members[1].SetID = members[1].SnapshotID }
					return members, op("map")
				},
				abortIncomplete: func() error { return op("abort") },
				deleteOwned: func() error { return op("delete") },
				release: func() { calls = append(calls, "release") },
				verifyAbsent: func(got []ADCopySnapshot) error {
					want := ids
					if tc.fail == "define" { want = ids[:1] }
					if !slices.Equal(got, want) { t.Fatal("verification scope mismatch") }
					return op("verify")
				},
			}
			out, err := runADNoWriterFixture(ops, volumes, func(got []ADCopySnapshot) error {
				if !slices.Equal(got, ids) { t.Fatal("incorrect recorded identities") }
				return op("record")
			})
			if !slices.Equal(calls, tc.want) { t.Fatalf("lifecycle=%v wanted=%v", calls, tc.want) }
			if tc.fail == "" {
				if err != nil || out.State != "no_writer_snapshot_set_fixture_pass" ||
					out.CleanupState != "owned_cleanup_calls_succeeded" ||
					out.AbsenceState != "owned_snapshot_absence_observed_after_release" || len(out.Members) != 2 {
					t.Fatalf("fixture failed: %+v %v", out, err)
				}
			} else if err == nil || out.State != "fixture_not_passed" {
				t.Fatalf("failure promoted to success: %+v %v", out, err)
			}
			if out.CoverageState != "not_established" || out.CaptureState != "not_performed" ||
				out.WriterCoordinationState != "not_performed" || out.AuthorizationState != "not_performed" {
				t.Fatal("lab fixture promoted to capture or authority")
			}
			if tc.fail == "delete" && out.CleanupState != "owned_cleanup_failed" { t.Fatal("cleanup failure lost") }
			if tc.fail == "verify" && out.AbsenceState != "owned_snapshot_absence_unverified" { t.Fatal("absence failure lost") }
		})
	}
	t.Log("NO_WRITER_SNAPSHOT_LIFECYCLE_FIXTURE_PASS no_native_snapshots=true failures_preserved=true")
}

func TestADNoWriterSnapshotFixtureRefusals(t *testing.T) {
	volumes, ids, members := adNoWriterTestRecords()
	for _, bad := range [][]string{nil, volumes[:1], {volumes[0], volumes[0]}, {volumes[0], `C:\`}} {
		if err := validateADNoWriterFixtureVolumes(bad); err == nil { t.Fatal("invalid fixture scope accepted") }
	}
	if err := validateADNoWriterAttributes(0x10 | 0x20000); err != nil { t.Fatal(err) }
	for _, flags := range []uint32{0, 0x11, 0x14, 0x18, 0x30, 0x80010, 0x100010, 0x200010} {
		if err := validateADNoWriterAttributes(flags); err == nil { t.Fatalf("invalid fixture attributes %#x", flags) }
	}
	if err := validateADNoWriterFixtureMembers(ids, members); err != nil { t.Fatal(err) }
	for _, bad := range [][]ADNoWriterSnapshotMember{nil, members[:1], {members[0], members[0]}} {
		if err := validateADNoWriterFixtureMembers(ids, bad); err == nil { t.Fatal("invalid mapping accepted") }
	}
	members[1].ProviderID = "00000000-0000-0000-0000-000000000000"
	if err := validateADNoWriterFixtureMembers(ids, members); err == nil { t.Fatal("zero provider accepted") }
}
