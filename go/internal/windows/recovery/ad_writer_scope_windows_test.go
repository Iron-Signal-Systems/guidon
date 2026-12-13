// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"testing"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADWriterScopeRootObservations(t *testing.T) {
	in := ad.VSSInventory{Writers: []ad.VSSWriterObservation{{
		WriterID: "writer", InstanceID: "instance", ComponentCount: 1,
		Details: &ad.VSSWriterDetails{
			IncludeFileSets: []ad.VSSFileSet{{Path: "source"}},
			ExcludeFileSets: []ad.VSSFileSet{{Path: "excluded"}},
			AlternateMappings: []ad.VSSFileSet{{Path: "restore-only"}},
			Components: []ad.VSSComponentObservation{{Name: "db", FileSets: []ad.VSSFileSet{{Path: "source"}, {Path: "missing"}}}},
		},
	}}}
	volume := `\\?\Volume{11111111-1111-4111-8111-111111111111}\`
	calls := make(map[string]int)
	out, err := inspectADWriterScope(in, func(s string) (string, error) { return s, nil }, func(s string) (string, string, error) {
		calls[s]++
		if s == "missing" {
			return "", "", errors.New("not found")
		}
		return volume + "data", volume, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Paths) != 2 || len(out.ObservedRootVolumes) != 1 || calls["source"] != 1 ||
		calls["excluded"] != 0 || calls["restore-only"] != 0 ||
		out.PathState != "one_or_more_roots_unresolved" || out.CoverageState != "not_established" ||
		out.CaptureState != "not_performed" || out.Paths[0].VolumeGUID != "" {
		t.Fatalf("unexpected observation: %+v calls=%v", out, calls)
	}
}

func TestADWriterScopeRejectsInconsistentVolume(t *testing.T) {
	in := ad.VSSInventory{Writers: []ad.VSSWriterObservation{{
		WriterID: "writer", InstanceID: "instance",
		Details: &ad.VSSWriterDetails{IncludeFileSets: []ad.VSSFileSet{{Path: "source"}}},
	}}}
	out, err := inspectADWriterScope(in, func(s string) (string, error) { return s, nil }, func(string) (string, string, error) {
		return `\\?\Volume{11111111-1111-4111-8111-111111111111}\data`, `\\?\Volume{22222222-2222-4222-8222-222222222222}\`, nil
	})
	if err != nil || len(out.ObservedRootVolumes) != 0 || out.Paths[0].State != "root_unresolved" {
		t.Fatalf("inconsistent volume accepted: %+v %v", out, err)
	}
}
