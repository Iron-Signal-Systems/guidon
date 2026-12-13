// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import "testing"

func selectionWriter(id, instance string, components ...VSSComponentObservation) VSSWriterObservation {
	return VSSWriterObservation{WriterID: id, InstanceID: instance, ComponentCount: uint32(len(components)), Details: &VSSWriterDetails{Components: components}}
}

func TestADSelectionClosureAndHierarchy(t *testing.T) {
	in := VSSInventory{Writers: []VSSWriterObservation{
		selectionWriter(adNTDSWriterID, "a", VSSComponentObservation{Type: 1, Name: "database", Dependencies: []VSSDependency{{WriterID: "extra", ComponentName: "support"}}}),
		selectionWriter(adDFSRWriterID, "b", VSSComponentObservation{Type: 2, Name: "sysvol", Selectable: true},
			VSSComponentObservation{Type: 2, Name: "child", LogicalPath: "SYSVOL", Selectable: true},
			VSSComponentObservation{Type: 2, Name: "data", LogicalPath: "sysvol\\child"},
			VSSComponentObservation{Type: 2, Name: "sysvol-other"}),
		selectionWriter(adRegistryWriterID, "c", VSSComponentObservation{Type: 2, Name: "registry"}),
		selectionWriter("extra", "d", VSSComponentObservation{Type: 2, Name: "support", Dependencies: []VSSDependency{{WriterID: adNTDSWriterID, ComponentName: "database"}}}),
		selectionWriter("unrelated", "e", VSSComponentObservation{Type: 2, Name: "os"}),
	}}
	out, err := SelectADWriterCandidates(in)
	if err != nil || out.State != "candidate_dependency_closure_observed" || len(out.Writers) != 4 || len(out.Blockers) != 0 {
		t.Fatalf("selection: %+v %v", out, err)
	}
	c := out.Writers[1].Components
	if c[0].Inclusion != "explicit_candidate" || c[1].Inclusion != "implicit_under_selectable_ancestor" ||
		c[2].Ancestor == nil || c[2].Ancestor.Name != "sysvol" || c[3].Inclusion != "explicit_candidate" {
		t.Fatalf("hierarchy: %+v", c)
	}
	if out.CoverageState != "not_established" || out.AuthorizationState != "not_performed" {
		t.Fatal("candidate promoted to capture authority")
	}
}

func TestADSelectionMissingAndAmbiguous(t *testing.T) {
	in := VSSInventory{Writers: []VSSWriterObservation{
		selectionWriter(adNTDSWriterID, "a", VSSComponentObservation{Type: 1, Name: "db", Dependencies: []VSSDependency{{WriterID: "unknown", ComponentName: "missing"}}}),
		selectionWriter(adRegistryWriterID, "b", VSSComponentObservation{Type: 2, Name: "reg"}),
		selectionWriter(adRegistryWriterID, "c", VSSComponentObservation{Type: 2, Name: "reg"}),
	}}
	out, err := SelectADWriterCandidates(in)
	if err != nil || out.State != "candidate_blocked" || len(out.Blockers) != 3 {
		t.Fatalf("missing/ambiguous selection: %+v %v", out, err)
	}
}

func TestADSelectionRefusesMalformedHierarchy(t *testing.T) {
	w := selectionWriter(adNTDSWriterID, "a", VSSComponentObservation{Type: 1, Name: "db", LogicalPath: "bad\\\\path"})
	if _, err := SelectADWriterCandidates(VSSInventory{Writers: []VSSWriterObservation{w}}); err == nil {
		t.Fatal("malformed logical hierarchy accepted")
	}
}
