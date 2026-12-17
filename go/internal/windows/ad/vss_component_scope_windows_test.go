// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"reflect"
	"testing"
)

func TestVSSWriterComponentScope(t *testing.T) {
	w := VSSWriterObservation{WriterID: "writer", InstanceID: "instance", Details: &VSSWriterDetails{
		Components: []VSSComponentObservation{
			{Type: 2, Name: "parent", Selectable: true},
			{Type: 2, Name: "child", LogicalPath: "parent"},
			{Type: 2, Name: "sibling", LogicalPath: "parent", Selectable: true},
			{Type: 2, Name: "mandatory"},
			{Type: 2, Name: "unrelated", Selectable: true},
		},
	}}
	ref := func(i int) VSSComponentRef {
		c := w.Details.Components[i]
		return VSSComponentRef{w.WriterID, w.InstanceID, c.LogicalPath, c.Name}
	}
	rows, err := ClassifyVSSWriterComponentSelection(w, []VSSComponentRef{ref(1)})
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{"explicit_candidate", "implicit_under_selectable_ancestor",
		"implicit_under_selectable_ancestor", "explicit_candidate", "not_selected"}
	for i, r := range rows {
		if r.Inclusion != expected[i] {
			t.Fatalf("inclusion %d = %s, want %s", i, r.Inclusion, expected[i])
		}
		if i == 1 || i == 2 {
			if r.Ancestor == nil || *r.Ancestor != ref(0) {
				t.Fatal("implicit ancestor identity missing")
			}
		}
	}
	rows, err = ClassifyVSSWriterComponentSelection(w, []VSSComponentRef{ref(2)})
	if err != nil || rows[0].Inclusion != "not_selected" || rows[2].Inclusion != "explicit_candidate" ||
		rows[1].Inclusion != "not_selected" || rows[3].Inclusion != "explicit_candidate" {
		t.Fatalf("selectable child scope mismatch: %+v %v", rows, err)
	}
	rows, err = ClassifyVSSWriterComponentSelection(w, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Inclusion != "not_selected" {
			t.Fatal("empty request participated in writer")
		}
	}
	all := []VSSComponentRef{ref(0), ref(1), ref(2), ref(3), ref(4)}
	rows, err = ClassifyVSSWriterComponentSelection(w, all)
	whole, wholeErr := classifyWholeWriter(w)
	if err != nil || wholeErr != nil || !reflect.DeepEqual(rows, whole) {
		t.Fatal("whole-writer selection differs from all-components request")
	}
	if _, err := ClassifyVSSWriterComponentSelection(w, []VSSComponentRef{ref(1), ref(1)}); err == nil {
		t.Fatal("accepted duplicate requested reference")
	}
	if _, err := ClassifyVSSWriterComponentSelection(w, []VSSComponentRef{{Name: "missing"}}); err == nil {
		t.Fatal("accepted unobserved requested reference")
	}
}
