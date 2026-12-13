// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADWriterPathObservation describes a directory-root lookup, not the files
// below it. Alternate locations and exclusions remain in the writer inventory.
type ADWriterPathObservation struct {
	DeclaredPath string `json:"declared_path"`
	ExpandedPath string `json:"expanded_path,omitempty"`
	ResolvedPath string `json:"resolved_path,omitempty"`
	VolumeGUID string `json:"volume_guid,omitempty"`
	State string `json:"state"`
	Diagnostic string `json:"diagnostic,omitempty"`
}

// ADWriterScope is read-only evidence for later capture planning.
type ADWriterScope struct {
	ObservedUTC time.Time `json:"observed_utc"`
	Inventory ad.VSSInventory `json:"inventory"`
	Dependencies []ad.VSSDependencyEdge `json:"dependencies"`
	Paths []ADWriterPathObservation `json:"paths"`
	ObservedRootVolumes []string `json:"observed_root_volumes"`
	DependencyState string `json:"dependency_state"`
	PathState string `json:"path_state"`
	CoverageState string `json:"coverage_state"`
	CaptureState string `json:"capture_state"`
}

// InspectADWriterScope observes live VSS metadata and resolves declared
// source roots using the existing native handle-based volume resolver.
// No snapshot, backup, restore, file-content read or source selection occurs.
func InspectADWriterScope() (ADWriterScope, error) {
	inventory, err := ad.DiscoverVSSComponents()
	if err != nil {
		return ADWriterScope{}, err
	}
	out, err := inspectADWriterScope(inventory, expandSourcePath, resolveSource)
	if err != nil {
		return ADWriterScope{}, err
	}
	out.ObservedUTC = time.Now().UTC()
	return out, nil
}

func inspectADWriterScope(inventory ad.VSSInventory, expand func(string) (string, error), resolve func(string) (string, string, error)) (ADWriterScope, error) {
	var out ADWriterScope
	edges, err := ad.ResolveVSSDependencies(inventory)
	if err != nil {
		return out, err
	}
	out.Inventory = inventory
	out.Dependencies = edges
	out.DependencyState = "declared_targets_unique_or_none"
	for _, e := range edges {
		if e.State != "unique_target_observed" {
			out.DependencyState = "declared_targets_unresolved"
		}
	}
	// Preserve exact declarations rather than case-folding paths on a
	// potentially case-sensitive directory. Resolve each unique string once.
	paths := make(map[string]bool)
	add := func(sets []ad.VSSFileSet) error {
		for _, f := range sets {
			if f.Path == "" {
				return fmt.Errorf("empty writer file-set root")
			}
			paths[f.Path] = true
			if len(paths) > 4096 {
				return fmt.Errorf("writer root observation limit exceeded")
			}
		}
		return nil
	}
	for _, w := range inventory.Writers {
		if err := add(w.Details.IncludeFileSets); err != nil {
			return out, err
		}
		for _, c := range w.Details.Components {
			if err := add(c.FileSets); err != nil {
				return out, err
			}
		}
	}
	keys := make([]string, 0, len(paths))
	for path := range paths {
		keys = append(keys, path)
	}
	sort.Strings(keys)
	out.Paths = make([]ADWriterPathObservation, 0, len(keys))
	volumes := make(map[string]bool)
	out.PathState = "declared_source_roots_observed"
	if len(keys) == 0 {
		out.PathState = "no_declared_source_roots"
	}
	for _, path := range keys {
		p := observeADWriterRoot(path, expand, resolve)
		if p.State == "root_volume_observed" {
			volumes[p.VolumeGUID] = true
		} else {
			out.PathState = "one_or_more_roots_unresolved"
		}
		out.Paths = append(out.Paths, p)
	}
	out.ObservedRootVolumes = make([]string, 0, len(volumes))
	for v := range volumes {
		out.ObservedRootVolumes = append(out.ObservedRootVolumes, v)
	}
	sort.Strings(out.ObservedRootVolumes)
	out.CoverageState = "not_established"
	out.CaptureState = "not_performed"
	return out, nil
}

// observeADWriterRoot resolves a declaration, preserving failures without
// claiming coverage of any descendant or matching file.
func observeADWriterRoot(path string, expand func(string) (string, error), resolve func(string) (string, string, error)) ADWriterPathObservation {
	p := ADWriterPathObservation{DeclaredPath: path, State: "root_unresolved"}
	var err error
	p.ExpandedPath, err = expand(path)
	if err == nil {
		p.ResolvedPath, p.VolumeGUID, err = resolve(p.ExpandedPath)
	}
	if err == nil {
		g, e := guidRoot(p.ResolvedPath)
		v, ve := guidRoot(p.VolumeGUID)
		if e != nil || ve != nil || len(p.VolumeGUID) != 49 || !strings.EqualFold(g, v) {
			err = fmt.Errorf("inconsistent native root volume identity")
		} else {
			p.VolumeGUID = v
			p.State = "root_volume_observed"
		}
	}
	if err != nil {
		p.Diagnostic = err.Error()
		p.ResolvedPath = ""
		p.VolumeGUID = ""
	}
	return p
}
