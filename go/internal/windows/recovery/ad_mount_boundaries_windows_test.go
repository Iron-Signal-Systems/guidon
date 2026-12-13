// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"testing"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADMountRelativeValidation(t *testing.T) {
	for _, path := range []string{"Folder\\", "Folder\\Nested\\"} {
		if err := validateADMountRelative(path); err != nil {
			t.Fatalf("valid path %q: %v", path, err)
		}
	}
	for _, path := range []string{"", "Folder", "\\Folder\\", "C:\\", "Folder\\..\\", "Folder\\\\", "x*\\"} {
		if validateADMountRelative(path) == nil {
			t.Fatalf("accepted invalid mount path %q", path)
		}
	}
}

func TestADMountBoundaries(t *testing.T) {
	candidate := ADRecoveryScopeCandidate{
		DeclaredSets: []ADDeclaredFileSet{
			{Set: ad.VSSFileSet{Path: "a", Recursive: true}},
			{Set: ad.VSSFileSet{Path: "b", Recursive: true}},
			{Set: ad.VSSFileSet{Path: "c", Recursive: false}},
		},
		RootObservations: []ADWriterPathObservation{
			{DeclaredPath: "a", ResolvedPath: candidateVolume+"AD", VolumeGUID: candidateVolume, State: "root_volume_observed"},
			{DeclaredPath: "b", ResolvedPath: candidateVolume+"AD2", VolumeGUID: candidateVolume, State: "root_volume_observed"},
			{DeclaredPath: "c", ResolvedPath: candidateVolume, VolumeGUID: candidateVolume, State: "root_volume_observed"},
		},
	}
	calls := 0
	out, err := inspectADRecursiveMounts(candidate, func(v string) ([]ADMountedFolder, error) {
		calls++
		return []ADMountedFolder{{ParentVolume: v, RelativePath: "ad\\nested\\", State: "mounted_volume_unresolved"}}, nil
	})
	if err != nil || calls != 1 || len(out.RecursiveRoots) != 2 ||
		out.State != "boundary_review_required" ||
		out.RecursiveRoots[0].State != "registered_mount_crossing_requires_review" ||
		out.RecursiveRoots[1].State != "no_registered_mount_crossing_observed" ||
		out.CoverageState != "not_established" {
		t.Fatalf("incorrect boundary observation: %+v %v", out, err)
	}
	out, err = inspectADRecursiveMounts(candidate, func(string) ([]ADMountedFolder, error) {
		return nil, errors.New("enumeration failed")
	})
	if err != nil || out.RecursiveRoots[0].State != "mount_enumeration_unavailable" || out.State != "boundary_review_required" {
		t.Fatalf("enumeration failure lost: %+v %v", out, err)
	}
}

func TestADMountSegmentBoundary(t *testing.T) {
	if !mountUnderRoot(candidateVolume, candidateVolume, "Folder\\") ||
		!mountUnderRoot(candidateVolume+"Data", candidateVolume, "data\\Mount\\") ||
		mountUnderRoot(candidateVolume+"Data", candidateVolume, "Data2\\Mount\\") {
		t.Fatal("incorrect mounted-folder containment")
	}
}
