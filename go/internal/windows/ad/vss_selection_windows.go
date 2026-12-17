// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"strings"
)

// Stable documented writer class IDs, not localized names, paths or instances.
// https://learn.microsoft.com/windows/win32/vss/in-box-vss-writers
const (
	adNTDSWriterID = "b2014c9e-8711-4c5c-a5a9-3cf384484757"
	adDFSRWriterID = "2707761b-2324-473d-88eb-eb007a359533"
	adRegistryWriterID = "afbab4a2-367d-4d15-a586-71dbb18f8485"
)

// ADComponentCandidate describes a proposed inclusion, not an AddComponent call.
type ADComponentCandidate struct {
	Ref VSSComponentRef `json:"ref"`
	Type uint32 `json:"type"`
	Selectable bool `json:"selectable"`
	Inclusion string `json:"inclusion"`
	Ancestor *VSSComponentRef `json:"ancestor,omitempty"`
}

// ADWriterCandidate preserves why the writer participates.
type ADWriterCandidate struct {
	WriterID string `json:"writer_id"`
	InstanceID string `json:"instance_id"`
	Reason string `json:"reason"`
	Components []ADComponentCandidate `json:"components"`
}

// ADSelection is a conservative candidate, never an executable capture plan.
type ADSelection struct {
	Policy string `json:"policy"`
	Writers []ADWriterCandidate `json:"writers"`
	Blockers []string `json:"blockers"`
	State string `json:"state"`
	CoverageState string `json:"coverage_state"`
	AuthorizationState string `json:"authorization_state"`
}

// SelectADWriterCandidates includes all components of the three initial AD
// writer classes and transitively includes whole dependency writers. This
// deliberately over-approximates the required scope (e.g. unrelated DFSR
// replicated folders); no claim of minimum scope or recoverability is made.
// The initial profile requires DFSR-based SYSVOL, not FRS.
func SelectADWriterCandidates(inventory VSSInventory) (ADSelection, error) {
	out := ADSelection{
		Policy: "ad_core_whole_writer_candidate_v1",
		Writers: make([]ADWriterCandidate, 0),
		Blockers: make([]string, 0),
		State: "candidate_blocked",
		CoverageState: "not_established",
		AuthorizationState: "not_performed",
	}
	edges, err := ResolveVSSDependencies(inventory)
	if err != nil {
		return out, err
	}
	byClass := make(map[string][]int)
	byInstance := make(map[string]int)
	bySource := make(map[string][]VSSDependencyEdge)
	for i, w := range inventory.Writers {
		class, instance := strings.ToLower(w.WriterID), strings.ToLower(w.InstanceID)
		byClass[class] = append(byClass[class], i)
		byInstance[instance] = i
	}
	for _, e := range edges {
		instance := strings.ToLower(e.From.InstanceID)
		bySource[instance] = append(bySource[instance], e)
	}
	selected := make(map[int]string)
	queue := make([]int, 0)
	include := func(i int, reason string) {
		if _, exists := selected[i]; !exists {
			selected[i] = reason
			queue = append(queue, i)
		}
	}
	for _, seed := range []struct{ id, role string }{
		{adNTDSWriterID, "ntds"},
		{adDFSRWriterID, "dfsr_sysvol_candidate"},
		{adRegistryWriterID, "registry_dependency_candidate"},
	} {
		indices := byClass[seed.id]
		if len(indices) != 1 {
			out.Blockers = append(out.Blockers, fmt.Sprintf("required writer %s: observed %d instances", seed.role, len(indices)))
			continue
		}
		include(indices[0], seed.role)
	}
	// Queue membership is monotonic. Cyclic declared dependencies cannot
	// cause repeated work or unbounded recursion.
	for cursor := 0; cursor < len(queue); cursor++ {
		i := queue[cursor]
		w := inventory.Writers[i]
		for _, e := range bySource[strings.ToLower(w.InstanceID)] {
			if e.State != "unique_target_observed" || e.Target == nil {
				out.Blockers = append(out.Blockers, fmt.Sprintf("dependency of %s/%s: %s (%s/%s)", w.WriterID, e.From.Name, e.State, e.Declared.WriterID, e.Declared.ComponentName))
				continue
			}
			target, ok := byInstance[strings.ToLower(e.Target.InstanceID)]
			if !ok {
				return out, fmt.Errorf("resolved dependency instance missing")
			}
			include(target, "declared_dependency_writer")
		}
	}
	// Output in observed order, not map order.
	for i, w := range inventory.Writers {
		reason, ok := selected[i]
		if !ok {
			continue
		}
		components, err := classifyWholeWriter(w)
		if err != nil {
			return out, fmt.Errorf("writer %s: %w", w.WriterID, err)
		}
		if len(components) == 0 {
			out.Blockers = append(out.Blockers, fmt.Sprintf("selected writer %s has no observed components", w.WriterID))
		}
		if w.Details.UserProcedurePresent {
			out.Blockers = append(out.Blockers, fmt.Sprintf("selected writer %s declares an unreviewed restore procedure", w.WriterID))
		}
		out.Writers = append(out.Writers, ADWriterCandidate{w.WriterID, w.InstanceID, reason, components})
	}
	if len(out.Blockers) == 0 {
		out.State = "candidate_dependency_closure_observed"
	}
	return out, nil
}

func componentPathParts(path, name string) ([]string, error) {
	if name == "" || strings.ContainsAny(name, "\\") || strings.ContainsRune(name, 0) {
		return nil, fmt.Errorf("invalid logical component name")
	}
	var parts []string
	if path != "" {
		parts = strings.Split(path, "\\")
		if len(parts) > 128 {
			return nil, fmt.Errorf("logical component hierarchy too deep")
		}
		for _, p := range parts {
			if p == "" || strings.ContainsRune(p, 0) {
				return nil, fmt.Errorf("invalid logical path segment")
			}
		}
	}
	return append(parts, name), nil
}

// Whole-writer selection includes every component. For each component the
// outermost selectable ancestor, if any, supplies its implicit inclusion.
// Components without a selectable ancestor are explicit candidates even
// when they are themselves nonselectable.
// https://learn.microsoft.com/windows/win32/vss/working-with-selectability-for-backup
func classifyWholeWriter(w VSSWriterObservation) ([]ADComponentCandidate, error) {
	return classifyWriterSelection(w, nil)
}

// ClassifyVSSWriterComponentSelection models exact requested components and
// mandatory/implicit inclusions without calling AddComponent. An empty
// request does not participate in the writer.
func ClassifyVSSWriterComponentSelection(w VSSWriterObservation, required []VSSComponentRef) ([]ADComponentCandidate, error) {
	wanted := make(map[VSSComponentRef]bool, len(required))
	for _, ref := range required {
		if wanted[ref] {
			return nil, fmt.Errorf("duplicate requested component")
		}
		wanted[ref] = true
	}
	return classifyWriterSelection(w, wanted)
}

func classifyWriterSelection(w VSSWriterObservation, wanted map[VSSComponentRef]bool) ([]ADComponentCandidate, error) {
	if w.Details == nil || len(w.Details.Components) > 65536 {
		return nil, fmt.Errorf("missing or oversized component inventory")
	}
	byPath := make(map[string]int)
	parts := make([][]string, len(w.Details.Components))
	out := make([]ADComponentCandidate, 0, len(parts))
	for i, c := range w.Details.Components {
		if c.Type != 1 && c.Type != 2 {
			return nil, fmt.Errorf("unknown component type %d", c.Type)
		}
		p, err := componentPathParts(c.LogicalPath, c.Name)
		if err != nil {
			return nil, err
		}
		parts[i] = p
		full := strings.ToUpper(strings.Join(p, "\\"))
		if _, ok := byPath[full]; ok {
			return nil, fmt.Errorf("ambiguous full logical component path")
		}
		byPath[full] = i
		out = append(out, ADComponentCandidate{
			Ref: VSSComponentRef{w.WriterID, w.InstanceID, c.LogicalPath, c.Name},
			Type: c.Type,
			Selectable: c.Selectable,
			Inclusion: "not_selected",
		})
	}
	nearest := make([]int, len(parts))
	anchors := make([]bool, len(parts))
	matched := 0
	// A nonselectable requested child requires its nearest selectable
	// ancestor. Explicit selection of that ancestor includes descendants.
	for i, p := range parts {
		nearest[i] = -1
		for depth := 1; depth < len(p); depth++ {
			ancestor, ok := byPath[strings.ToUpper(strings.Join(p[:depth], "\\"))]
			if ok && out[ancestor].Selectable {
				nearest[i] = ancestor
			}
		}
		if wanted == nil || wanted[out[i].Ref] {
			matched++
			if out[i].Selectable || nearest[i] == -1 {
				anchors[i] = true
			} else {
				anchors[nearest[i]] = true
			}
		}
	}
	if wanted != nil && matched != len(wanted) {
		return nil, fmt.Errorf("requested component not observed in writer")
	}
	// Participating writers must include nonselectable components with
	// no selectable ancestor, even when they were not requested.
	if matched > 0 {
		for i := range out {
			if !out[i].Selectable && nearest[i] == -1 {
				anchors[i] = true
			}
		}
	}
	for i, p := range parts {
		if anchors[i] {
			out[i].Inclusion = "explicit_candidate"
		}
		for depth := 1; depth < len(p); depth++ {
			ancestor, ok := byPath[strings.ToUpper(strings.Join(p[:depth], "\\"))]
			if ok && out[ancestor].Selectable && anchors[ancestor] {
				ref := out[ancestor].Ref
				out[i].Ancestor = &ref
				out[i].Inclusion = "implicit_under_selectable_ancestor"
				break
			}
		}
	}
	return out, nil
}
