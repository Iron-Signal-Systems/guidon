// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

const candidateVolume = `\\?\Volume{11111111-1111-4111-8111-111111111111}\`

func TestADScopeRootRelation(t *testing.T) {
	for _, tc := range []struct{ root, target string; recurse, want bool }{
		{"AD", "AD", false, true},
		{"AD", "AD\\child", true, true},
		{"AD", "AD\\child", false, false},
		{"AD", "AD2", true, false},
		{"AD", "ad", true, false},
		{"", "AD", true, true},
	} {
		if got := rootRelated(candidateVolume+tc.root, candidateVolume+tc.target, tc.recurse); got != tc.want {
			t.Fatalf("root %q target %q: %v", tc.root, tc.target, got)
		}
	}
}

func TestADScopeCandidateSelectedRootsAndEvidence(t *testing.T) {
	id := ad.Identity{Hostname: "dc", DomainGUID: "domain", DomainDNS: "example.test", ForestDNS: "example.test", OSBuild: 14393}
	writer := func(class, instance, path string) ad.VSSWriterObservation {
		return ad.VSSWriterObservation{WriterID: class, InstanceID: instance, ComponentCount: 1, Details: &ad.VSSWriterDetails{
			SnapshotExclusionsState: "snapshot_exclusions_observed",
			Components: []ad.VSSComponentObservation{{Type: 2, Name: "component", FileSets: []ad.VSSFileSet{{Path: path, Filespec: "*", Recursive: true}}}},
		}}
	}
	in := ad.VSSInventory{Host: id, Writers: []ad.VSSWriterObservation{
		writer("b2014c9e-8711-4c5c-a5a9-3cf384484757", "a", "NTDS"),
		writer("2707761b-2324-473d-88eb-eb007a359533", "b", "SYSVOL"),
		writer("afbab4a2-367d-4d15-a586-71dbb18f8485", "c", "Registry"),
		writer("unrelated", "d", "OS"),
	}}
	meta := ad.RecoveryMetadata{
		Topology: ad.DirectoryTopology{Identity: id, DomainSID: "S-1-5-21-1-2-3"},
		NTDSPaths: map[string]ad.RegistryPath{
			"DSA Database file": {Value: "NTDS\\ntds.dit", Kind: "REG_SZ"},
			"Database log files path": {Value: "NTDS", Kind: "REG_SZ"},
			"DSA Working Directory": {Value: "NTDS", Kind: "REG_SZ"},
		},
		SYSVOLSubscription: ad.SYSVOLSubscription{Enabled: true, RootPath: "SYSVOL"},
		Shares: []ad.Share{{Name: "SYSVOL", Path: "SYSVOL"}, {Name: "NETLOGON", Path: "SYSVOL\\scripts"}},
	}
	in.Writers[3].Details.SnapshotExclusions = []ad.VSSFileSet{{Kind: "snapshot_exclude", Path: "NTDS", Filespec: "*.tmp"}}
	calls := map[string]int{}
	expand := func(s string)(string,error){return s,nil}
	resolve := func(s string)(string,string,error){calls[s]++;return candidateVolume+s,candidateVolume,nil}
	out, err := buildADRecoveryScopeCandidate(in, meta, expand, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.SelectedWriters) != 3 || len(out.ConfiguredPaths) != 6 || calls["OS"] != 0 ||
		len(out.SnapshotExclusionWriters) != 4 || len(out.SnapshotExclusionWriters[3].FileSets) != 1 ||
		len(out.Blockers) != 0 || out.State != "candidate_only_coverage_unverified" ||
		out.AuthorizationState != "not_performed" || out.CaptureState != "not_performed" {
		t.Fatalf("candidate: %+v", out)
	}
	in.ObservedUTC = time.Now()
	meta.ObservedUTC = time.Now()
	again, err := buildADRecoveryScopeCandidate(in, meta, expand, resolve)
	if err != nil || again.EvidenceSHA256 != out.EvidenceSHA256 {
		t.Fatalf("evidence changed with time: %v", err)
	}
	in.Writers[3].Details.SnapshotExclusionsState = "extended_interface_unavailable"
	blocked, err := buildADRecoveryScopeCandidate(in, meta, expand, resolve)
	if err != nil || blocked.State != "candidate_blocked" || blocked.SnapshotExclusionState != "one_or_more_writers_not_observed" {
		t.Fatalf("missing extended metadata not blocked: %+v %v", blocked, err)
	}
	in.Writers[3].Details.SnapshotExclusionsState = "snapshot_exclusions_observed"
	meta.Shares[1].Path = "Other"
	changed, err := buildADRecoveryScopeCandidate(in, meta, expand, resolve)
	if err != nil || changed.State != "candidate_blocked" || changed.EvidenceSHA256 == out.EvidenceSHA256 {
		t.Fatalf("changed path not reflected: %+v %v", changed, err)
	}
	meta.Topology.Identity.DomainGUID = "other"
	if _, err := buildADRecoveryScopeCandidate(in, meta, expand, resolve); err == nil {
		t.Fatal("cross-domain observation accepted")
	}
}
