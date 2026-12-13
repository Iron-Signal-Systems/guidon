// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import "testing"

func graphWriter(id, instance string, components ...VSSComponentObservation) VSSWriterObservation {
	return VSSWriterObservation{WriterID: id, InstanceID: instance, ComponentCount: uint32(len(components)), Details: &VSSWriterDetails{Components: components}}
}

func TestResolveVSSDependencies(t *testing.T) {
	source := graphWriter("writer-a", "instance-a", VSSComponentObservation{
		Name: "source", Dependencies: []VSSDependency{
			{WriterID: "WRITER-B", LogicalPath: "ROOT", ComponentName: "DATA"},
			{WriterID: "missing", ComponentName: "data"},
		},
	})
	target := graphWriter("writer-b", "instance-b", VSSComponentObservation{LogicalPath: "root", Name: "data"})
	in := VSSInventory{Writers: []VSSWriterObservation{source, target}}
	got, err := ResolveVSSDependencies(in)
	if err != nil || len(got) != 2 {
		t.Fatalf("edges=%v err=%v", got, err)
	}
	if got[0].State != "unique_target_observed" || got[0].Target == nil || got[0].Target.InstanceID != "instance-b" ||
		got[1].State != "target_not_observed" || got[1].Target != nil {
		t.Fatalf("incorrect dependency resolution: %+v", got)
	}
	in.Writers = append(in.Writers, graphWriter("writer-b", "instance-c", VSSComponentObservation{LogicalPath: "root", Name: "data"}))
	got, err = ResolveVSSDependencies(in)
	if err != nil || got[0].State != "ambiguous_target" || got[0].Target != nil {
		t.Fatalf("ambiguous target: %+v %v", got, err)
	}
}

func TestResolveVSSDependenciesRefusesInvalidInventory(t *testing.T) {
	for _, in := range []VSSInventory{
		{},
		{Writers: []VSSWriterObservation{{WriterID: "a", InstanceID: "b"}}},
		{Writers: []VSSWriterObservation{graphWriter("a", "b", VSSComponentObservation{Name: "x"}, VSSComponentObservation{Name: "X"})}},
		{Writers: []VSSWriterObservation{graphWriter("a", "b"), graphWriter("c", "B")}},
	} {
		if _, err := ResolveVSSDependencies(in); err == nil {
			t.Fatal("invalid inventory accepted")
		}
	}
}
