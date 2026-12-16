// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADSystemStateFilePlan retains declarations and live metadata observations.
// It is not a snapshot manifest, executable selection, or capture contract.
type ADSystemStateFilePlan struct {
	SystemState                         ADSystemStatePlan              `json:"system_state"`
	ObservedUTC                         time.Time                      `json:"observed_utc"`
	State                               string                         `json:"state"`
	CoverageState                       string                         `json:"coverage_state"`
	CaptureState                        string                         `json:"capture_state"`
	AuthorizationState                  string                         `json:"authorization_state"`
	DeclarationCounts                   map[string]int                 `json:"declaration_counts"`
	Declarations                        []ADSystemStateFileDeclaration `json:"declarations"`
	SnapshotExclusionWriters            []ADSystemStateSnapshotWriter  `json:"snapshot_exclusion_writers"`
	Roots                               []ADSystemStateFileRoot        `json:"roots"`
	SourceRoots                         int                            `json:"source_roots"`
	ExclusionRoots                      int                            `json:"exclusion_roots"`
	UnresolvedSourceRoots               int                            `json:"unresolved_source_roots"`
	UnresolvedExclusionRoots            int                            `json:"unresolved_exclusion_roots"`
	MissingLiveExclusionRoots           int                            `json:"missing_live_exclusion_roots"`
	UnboundVolumeRelativeExclusionRoots int                            `json:"unbound_volume_relative_exclusion_roots"`
	OtherUnresolvedExclusionRoots       int                            `json:"other_unresolved_exclusion_roots"`
	SourceVolumes                       []string                       `json:"source_volumes"`
	SourceVolumesOutsideCritical        []string                       `json:"source_volumes_outside_critical"`
	CriticalVolumesWithoutRoots         []string                       `json:"critical_volumes_without_source_roots"`
	VolumeMounts                        []ADMountVolumeObservation     `json:"volume_mounts"`
	RecursiveRoots                      []ADRecursiveRootBoundary      `json:"recursive_roots"`
	MountBoundaryState                  string                         `json:"mount_boundary_state"`
	OtherReparseState                   string                         `json:"other_reparse_state"`
	SpecialFiles                        ADSystemStateSpecialFiles      `json:"special_files"`
	Blockers                            []string                       `json:"blockers"`
}

// Role distinguishes data declarations from exclusions, ASR metadata and
// restore mappings; it does not imply VSS component or snapshot selection.
type ADSystemStateFileDeclaration struct {
	ADDeclaredFileSet
	Role                     string `json:"role"`
	FileSpecState            string `json:"file_spec_state"`
	RootObservationRequested bool   `json:"root_observation_requested"`
}

// An unavailable snapshot-exclusion interface is distinct from an empty
// exclusion list. Keep the state for every writer, including optimizer writers.
type ADSystemStateSnapshotWriter struct {
	WriterID   string `json:"writer_id"`
	InstanceID string `json:"instance_id"`
	State      string `json:"state"`
	Count      int    `json:"count"`
}

// A single exact declared path can serve both roles. Exclusion-only roots
// must never inflate the set of observed source volumes.
type ADSystemStateFileRoot struct {
	ADWriterPathObservation
	Source              bool    `json:"source"`
	Exclusion           bool    `json:"exclusion"`
	CriticalVolumeState string  `json:"critical_volume_state"`
	ResolutionState     string  `json:"resolution_state"`
	FailureStage        string  `json:"failure_stage,omitempty"`
	Win32ErrorCode      *uint32 `json:"win32_error_code,omitempty"`
}

// Explicit special-file rules are not native VSS writer declarations.
// The licensing list is not established; never invent paths to fill that gap.
type ADSystemStateSpecialFiles struct {
	LicensingState string         `json:"licensing_state"`
	DRMState       string         `json:"drm_state"`
	DRMExclusion   *ad.VSSFileSet `json:"drm_exclusion,omitempty"`
}

// InspectADSystemStateFilePlan performs one native VSS Identify census and
// one WSB critical-volume query. Only source/exclusion root metadata and
// registered mounted-folder boundaries are queried; no file data is read.
func InspectADSystemStateFilePlan() (ADSystemStateFilePlan, error) {
	inventory, err := ad.DiscoverVSSComponents()
	if err != nil {
		return ADSystemStateFilePlan{}, err
	}
	critical, err := providerCriticalVolumes()
	if err != nil {
		return ADSystemStateFilePlan{}, err
	}
	out, err := buildADSystemStateFilePlan(inventory, critical, time.Now().UTC(), expandSourcePath, resolveSource, enumerateADMountedFolders)
	if err == nil {
		out.ObservedUTC = time.Now().UTC()
	}
	return out, err
}

// buildADSystemStateFilePlan intentionally reuses the existing planner's
// inventory validation without extending the fixed AD core capture policy.
func buildADSystemStateFilePlan(inventory ad.VSSInventory, critical []Target, criticalUTC time.Time,
	expand func(string) (string, error), resolve func(string) (string, string, error),
	enumerate func(string) ([]ADMountedFolder, error)) (ADSystemStateFilePlan, error) {
	plan, err := buildADSystemStatePlan(inventory, critical, criticalUTC)
	if err != nil {
		return ADSystemStateFilePlan{}, err
	}
	out := ADSystemStateFilePlan{
		SystemState: plan, State: "system_state_file_plan_review_required",
		CoverageState: "not_established", CaptureState: "not_performed", AuthorizationState: "not_performed",
		DeclarationCounts: map[string]int{},
		Declarations: []ADSystemStateFileDeclaration{},
		SnapshotExclusionWriters: []ADSystemStateSnapshotWriter{},
		Roots: []ADSystemStateFileRoot{},
		SourceVolumes: []string{}, SourceVolumesOutsideCritical: []string{}, CriticalVolumesWithoutRoots: []string{},
		SpecialFiles: ADSystemStateSpecialFiles{
			LicensingState: "explicit_licensing_file_list_not_established",
			DRMState: "os_version_special_file_policy_unverified",
		},
	}
	blockers := map[string]bool{}
	for _, b := range plan.Blockers {
		blockers[b] = true
	}
	criticalVolumes := map[string]bool{}
	for _, v := range plan.CriticalVolumes {
		criticalVolumes[v.VolumeGUID] = true
	}
	// Collect exact strings first, before native calls. Do not collapse
	// potentially case-sensitive paths or perform alternate-location lookup.
	roots := map[string]ADSystemStateFileRoot{}
	addRoot := func(path string, source, exclusion bool) error {
		r, exists := roots[path]
		if !exists && len(roots) >= 4096 {
			return fmt.Errorf("system-state root observation limit exceeded")
		}
		r.Source = r.Source || source
		r.Exclusion = r.Exclusion || exclusion
		roots[path] = r
		return nil
	}
	var sources []ADDeclaredFileSet
	add := func(w ad.VSSWriterObservation, ref *ad.VSSComponentRef, sets []ad.VSSFileSet, role string) error {
		source := role == "required_component" || role == "writer_include_review"
		exclusion := role == "writer_exclusion" || role == "snapshot_exclusion"
		for _, set := range sets {
			if len(out.Declarations) >= 65536 || set.Path == "" || set.Filespec == "" {
				return fmt.Errorf("invalid system-state file declaration or declaration limit exceeded")
			}
			if !systemStateFileSetKind(role, set.Kind, ref != nil) {
				return fmt.Errorf("inconsistent system-state file declaration kind")
			}
			d := ADDeclaredFileSet{WriterID: w.WriterID, InstanceID: w.InstanceID, Component: ref, Set: set}
			row := ADSystemStateFileDeclaration{ADDeclaredFileSet: d, Role: role,
				FileSpecState: "not_evaluated", RootObservationRequested: source || exclusion}
			if source || exclusion {
				row.FileSpecState = "filename_pattern_shape_observed_matching_unverified"
				if validateADFileSpec(set.Filespec) != nil || strings.IndexFunc(set.Filespec, unicode.IsControl) >= 0 {
					row.FileSpecState = "filename_pattern_requires_review"
					blockers["system_state_file_specification_requires_review"] = true
				}
				if err := addRoot(set.Path, source, exclusion); err != nil {
					return err
				}
			}
			if source {
				sources = append(sources, d)
				if set.AlternateLocation != "" {
					blockers["system_state_alternate_source_requires_review"] = true
				}
				if set.BackupTypeMask == nil {
					blockers["system_state_backup_type_mask_unavailable"] = true
				}
			}
			if role == "restore_mapping" {
				blockers["system_state_alternate_restore_mapping_requires_review"] = true
			}
			out.Declarations = append(out.Declarations, row)
			out.DeclarationCounts[role]++
		}
		return nil
	}
	for _, w := range inventory.Writers {
		d := w.Details // Component identities validated by buildADSystemStatePlan.
		if len(d.IncludeFileSets) != int(w.IncludeFileCount) || len(d.ExcludeFileSets) != int(w.ExcludeFileCount) {
			return out, fmt.Errorf("writer file declaration count mismatch")
		}
		out.SnapshotExclusionWriters = append(out.SnapshotExclusionWriters, ADSystemStateSnapshotWriter{
			WriterID: w.WriterID, InstanceID: w.InstanceID, State: d.SnapshotExclusionsState, Count: len(d.SnapshotExclusions),
		})
		if d.SnapshotExclusionsState != "snapshot_exclusions_observed" {
			if len(d.SnapshotExclusions) != 0 {
				return out, fmt.Errorf("snapshot exclusions present without observed inventory state")
			}
			blockers["system_state_snapshot_exclusion_inventory_unavailable"] = true
		}
		if err := add(w, nil, d.SnapshotExclusions, "snapshot_exclusion"); err != nil {
			return out, err
		}
		if w.Usage != systemStateBootableUsage && w.Usage != systemStateServiceUsage {
			continue
		}
		isASR := strings.EqualFold(w.WriterID, asrWriterClass)
		role := "writer_include_review"
		if isASR {
			role = "asr_metadata"
		}
		if err := add(w, nil, d.IncludeFileSets, role); err != nil {
			return out, err
		}
		if err := add(w, nil, d.ExcludeFileSets, "writer_exclusion"); err != nil {
			return out, err
		}
		if err := add(w, nil, d.AlternateMappings, "restore_mapping"); err != nil {
			return out, err
		}
		for _, c := range d.Components {
			ref := &ad.VSSComponentRef{WriterID: w.WriterID, InstanceID: w.InstanceID, LogicalPath: c.LogicalPath, Name: c.Name}
			role := "required_component"
			if c.Flags&notSystemStateFlag != 0 {
				role = "flag_excluded_component"
			} else if isASR {
				role = "asr_metadata"
			}
			if err := add(w, ref, c.FileSets, role); err != nil {
				return out, err
			}
		}
	}
	// Server 2012 and later: Microsoft explicitly excludes DRM files
	// recursively. Its referenced licensing list is not enumerated in
	// the current document; retain the unresolved review gate.
	// https://learn.microsoft.com/windows/win32/vss/locating-additional-system-files
	if inventory.Host.OSBuild >= 9200 {
		set := ad.VSSFileSet{Kind: "documented_drm_exclusion", Path: `%ProgramData%\Microsoft\Windows\DRM\`, Filespec: "*", Recursive: true}
		out.SpecialFiles.DRMExclusion = &set
		out.SpecialFiles.DRMState = "documented_exclusion_matching_unverified"
		if err := addRoot(set.Path, false, true); err != nil {
			return out, err
		}
	}
	keys := make([]string, 0, len(roots))
	for p := range roots {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	sourceVolumes := map[string]bool{}
	sourceObservations := []ADWriterPathObservation{}
	for _, key := range keys {
		r := observeSystemStateFileRoot(key, roots[key], expand, resolve)
		r.CriticalVolumeState = "unresolved"
		if r.State == "root_volume_observed" {
			r.CriticalVolumeState = "not_in_observed_critical_volumes"
			if criticalVolumes[r.VolumeGUID] {
				r.CriticalVolumeState = "observed_critical_volume"
			}
		}
		if r.Source {
			out.SourceRoots++
			sourceObservations = append(sourceObservations, r.ADWriterPathObservation)
			if r.State == "root_volume_observed" {
				sourceVolumes[r.VolumeGUID] = true
			} else {
				out.UnresolvedSourceRoots++
				blockers["system_state_source_roots_unresolved"] = true
			}
		}
		if r.Exclusion {
			out.ExclusionRoots++
			if r.State != "root_volume_observed" {
				// A missing live root does not prove an absent snapshot match.
				out.UnresolvedExclusionRoots++
				blockers["system_state_exclusion_roots_unresolved"] = true
				switch r.ResolutionState {
				case "live_root_not_found":
					out.MissingLiveExclusionRoots++
				case "volume_relative_exclusion_scope_unbound":
					out.UnboundVolumeRelativeExclusionRoots++
					blockers["system_state_volume_relative_exclusion_scope_unbound"] = true
				default:
					out.OtherUnresolvedExclusionRoots++
				}
			}
		}
		out.Roots = append(out.Roots, r)
	}
	if out.SourceRoots == 0 {
		blockers["system_state_no_ordinary_source_roots_observed"] = true
	}
	for v := range sourceVolumes {
		out.SourceVolumes = append(out.SourceVolumes, v)
		if !criticalVolumes[v] {
			out.SourceVolumesOutsideCritical = append(out.SourceVolumesOutsideCritical, v)
			blockers["system_state_source_volume_outside_critical_inventory"] = true
		}
	}
	for v := range criticalVolumes {
		if !sourceVolumes[v] {
			out.CriticalVolumesWithoutRoots = append(out.CriticalVolumesWithoutRoots, v)
		}
	}
	sort.Strings(out.SourceVolumes)
	sort.Strings(out.SourceVolumesOutsideCritical)
	sort.Strings(out.CriticalVolumesWithoutRoots)
	// Only recursively declared ordinary sources are relevant here.
	// Exclusions, ASR, alternate locations and held components do not
	// become traversal or capture instructions.
	boundaries, err := inspectADDeclaredRecursiveMounts(sources, sourceObservations, enumerate)
	if err != nil {
		return out, err
	}
	out.VolumeMounts, out.RecursiveRoots = boundaries.VolumeMounts, boundaries.RecursiveRoots
	out.MountBoundaryState, out.OtherReparseState = boundaries.State, boundaries.OtherReparseState
	if boundaries.State == "boundary_review_required" {
		blockers["system_state_recursive_mount_boundaries_require_review"] = true
	}
	for b := range blockers {
		out.Blockers = append(out.Blockers, b)
	}
	sort.Strings(out.Blockers)
	return out, nil
}

// systemStateFileSetKind catches inconsistent group/descriptor shapes before
// resolving paths. Native file, database and log descriptors are distinct.
func systemStateFileSetKind(role, kind string, component bool) bool {
	switch role {
	case "writer_exclusion":
		return !component && kind == "exclude"
	case "snapshot_exclusion":
		return !component && kind == "snapshot_exclude"
	case "restore_mapping":
		return !component && kind == "restore_mapping"
	case "writer_include_review":
		return !component && kind == "include"
	case "required_component", "flag_excluded_component", "asr_metadata":
		if component {
			return kind == "file" || kind == "database" || kind == "database_log"
		}
		return role == "asr_metadata" && kind == "include"
	default:
		return false
	}
}

// observeSystemStateFileRoot retains the existing root observation and its
// success criteria. Additional classification is diagnostic only: neither a
// live open failure nor an unbound exclusion establishes snapshot absence.
func observeSystemStateFileRoot(path string, root ADSystemStateFileRoot, expand func(string) (string, error),
	resolve func(string) (string, string, error)) ADSystemStateFileRoot {
	root.ResolutionState = "root_resolution_failed"
	var nativeErr error
	root.ADWriterPathObservation = observeADWriterRoot(path, func(path string) (string, error) {
		expanded, err := expand(path)
		if err != nil {
			nativeErr = err
			root.FailureStage = "expand_environment"
		}
		return expanded, err
	}, func(path string) (string, string, error) {
		// An exclusion beginning with one backslash is volume-relative,
		// not a local fully qualified path. Its scope is not established.
		// Never qualify it with the current drive, enumerate volumes for
		// it, or let a shared source/exclusion root bypass source policy.
		if root.Exclusion && !root.Source && isSystemStateVolumeRelativeRoot(path) {
			root.ResolutionState = "volume_relative_exclusion_scope_unbound"
			root.FailureStage = "bind_volume_relative_exclusion"
			return "", "", fmt.Errorf("volume-relative exclusion has no established volume scope")
		}
		if err := validateSystemStateFileRoot(path); err != nil {
			root.FailureStage = "validate_expanded_path"
			return "", "", err
		}
		final, volume, err := resolve(path)
		if err != nil {
			nativeErr = err
			root.FailureStage = "resolve_source_metadata"
			if _, ok := err.(*sourceMetadataOpenError); ok {
				root.FailureStage = "open_source_metadata"
			}
		}
		return final, volume, err
	})
	if root.State == "root_volume_observed" {
		root.ResolutionState = "root_volume_observed"
		return root
	}
	if root.FailureStage == "" {
		// observeADWriterRoot rejected a returned volume/path identity.
		root.FailureStage = "validate_resolved_volume_identity"
	}
	// Win32 error 2 or 3 is a not-found observation only at the actual
	// metadata open (OPEN_EXISTING), not environment expansion, final-path
	// lookup, or other token/metadata failures. Keep the numeric code even
	// when its failure stage does not establish live root absence.
	// https://learn.microsoft.com/windows/win32/debug/system-error-codes--0-499-
	// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew
	var code syscall.Errno
	if errors.As(nativeErr, &code) && code != 0 && uint64(code) <= uint64(^uint32(0)) {
		number := uint32(code)
		root.Win32ErrorCode = &number
		switch {
		case root.FailureStage == "open_source_metadata" &&
			(code == syscall.ERROR_FILE_NOT_FOUND || code == syscall.ERROR_PATH_NOT_FOUND):
			root.ResolutionState = "live_root_not_found"
		case code == syscall.ERROR_ACCESS_DENIED:
			root.ResolutionState = "native_access_denied"
		}
	}
	return root
}

// isSystemStateVolumeRelativeRoot checks only the syntax of a single-rooted
// pathname. It deliberately does not decide whether the declaration applies
// to one, several, or all volumes.
func isSystemStateVolumeRelativeRoot(path string) bool {
	return strings.HasPrefix(path, "\\") && !strings.HasPrefix(path, "\\\\") &&
		strings.IndexFunc(path, unicode.IsControl) < 0 && validateSystemStateRootSuffix(path[1:]) == nil
}

// validateSystemStateFileRoot refuses device, UNC, relative, wildcard and
// ambiguous segment paths before the native metadata-only handle lookup.
func validateSystemStateFileRoot(path string) error {
	if strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return fmt.Errorf("control character in system-state root")
	}
	var suffix string
	if _, err := guidRoot(path); err == nil {
		suffix = path[49:]
	} else if len(path) >= 3 && ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) && path[1:3] == ":\\" {
		suffix = path[3:]
	} else {
		return fmt.Errorf("system-state root is not a local absolute path")
	}
	return validateSystemStateRootSuffix(suffix)
}

// Validate the segments without assigning a volume identity. Shared by
// local absolute path validation and held volume-relative exclusion syntax.
func validateSystemStateRootSuffix(suffix string) error {
	if strings.ContainsAny(suffix, ":/*?<>|\"%") {
		return fmt.Errorf("unsupported system-state root path")
	}
	if suffix == "\\" {
		return fmt.Errorf("ambiguous system-state root segment")
	}
	suffix = strings.TrimSuffix(suffix, "\\")
	if suffix == "" {
		return nil
	}
	for _, part := range strings.Split(suffix, "\\") {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return fmt.Errorf("ambiguous system-state root segment")
		}
		// DOS device names can alias device handles rather than files.
		// Refuse even with a suffix, e.g. NUL.txt or COM1.log.
		base := strings.ToUpper(strings.TrimRight(strings.SplitN(part, ".", 2)[0], " "))
		switch base {
		case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
			return fmt.Errorf("device name in system-state root")
		}
		if (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) &&
			len([]rune(base[3:])) == 1 && strings.Contains("0123456789¹²³", base[3:]) {
			return fmt.Errorf("device name in system-state root")
		}
	}
	return nil
}
