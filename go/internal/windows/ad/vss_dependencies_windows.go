// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"strings"
)

// VSSComponentRef identifies an observed component in a specific writer
// instance. Writer IDs alone are insufficient when multiple instances exist.
type VSSComponentRef struct {
	WriterID string `json:"writer_id"`
	InstanceID string `json:"instance_id"`
	LogicalPath string `json:"logical_path"`
	Name string `json:"name"`
}

// VSSDependencyEdge preserves both the declaration and its observed resolution.
// Missing or ambiguous targets are not silently treated as satisfied.
type VSSDependencyEdge struct {
	From VSSComponentRef `json:"from"`
	Declared VSSDependency `json:"declared"`
	Target *VSSComponentRef `json:"target,omitempty"`
	State string `json:"state"`
}

type vssComponentKey struct {
	writer, path, name string
}

func dependencyKey(writer, path, name string) vssComponentKey {
	return vssComponentKey{strings.ToUpper(writer), strings.ToUpper(path), strings.ToUpper(name)}
}

// ResolveVSSDependencies indexes the observed writer class, logical path and
// component name, and resolves only unique exact component identities.
// It neither selects components nor infers implicit hierarchy relationships.
// https://learn.microsoft.com/windows/win32/vss/dependencies-between-components-managed-by-different-writers
func ResolveVSSDependencies(inventory VSSInventory) ([]VSSDependencyEdge, error) {
	if len(inventory.Writers) == 0 || len(inventory.Writers) > vssWriterLimit {
		return nil, fmt.Errorf("invalid VSS writer inventory size")
	}
	index := make(map[vssComponentKey][]VSSComponentRef)
	instances := make(map[string]bool)
	var remaining uint32 = 65536
	for _, w := range inventory.Writers {
		instance := strings.ToUpper(w.InstanceID)
		if w.WriterID == "" || instance == "" || instances[instance] || w.Details == nil {
			return nil, fmt.Errorf("missing or duplicate writer instance or detailed metadata")
		}
		instances[instance] = true
		if len(w.Details.Components) != int(w.ComponentCount) {
			return nil, fmt.Errorf("writer component count mismatch")
		}
		for _, c := range w.Details.Components {
			if remaining == 0 || c.Name == "" {
				return nil, fmt.Errorf("invalid component or inventory budget exceeded")
			}
			remaining--
			k := dependencyKey(w.WriterID, c.LogicalPath, c.Name)
			for _, other := range index[k] {
				if strings.EqualFold(other.InstanceID, w.InstanceID) {
					return nil, fmt.Errorf("duplicate component identity within writer instance")
				}
			}
			index[k] = append(index[k], VSSComponentRef{w.WriterID, w.InstanceID, c.LogicalPath, c.Name})
		}
	}
	edges := make([]VSSDependencyEdge, 0)
	for _, w := range inventory.Writers {
		for _, c := range w.Details.Components {
			for _, d := range c.Dependencies {
				if remaining == 0 || d.WriterID == "" || d.ComponentName == "" {
					return nil, fmt.Errorf("invalid dependency or inventory budget exceeded")
				}
				remaining--
				e := VSSDependencyEdge{
					From: VSSComponentRef{w.WriterID, w.InstanceID, c.LogicalPath, c.Name},
					Declared: d,
				}
				targets := index[dependencyKey(d.WriterID, d.LogicalPath, d.ComponentName)]
				switch len(targets) {
				case 0:
					e.State = "target_not_observed"
				case 1:
					target := targets[0]
					e.Target = &target
					e.State = "unique_target_observed"
				default:
					e.State = "ambiguous_target"
				}
				edges = append(edges, e)
			}
		}
	}
	return edges, nil
}
