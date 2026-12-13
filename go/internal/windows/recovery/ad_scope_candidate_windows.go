// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADDeclaredFileSet retains the source and writer ownership of a declaration.
// The path observation is not proof that any file matches the specification.
type ADDeclaredFileSet struct {
	WriterID string `json:"writer_id"`
	InstanceID string `json:"instance_id"`
	Component *ad.VSSComponentRef `json:"component,omitempty"`
	Set ad.VSSFileSet `json:"file_set"`
}

// ADPathCorrelation reports only matching directory-root relationships.
type ADPathCorrelation struct {
	Role string `json:"role"`
	Path ADWriterPathObservation `json:"path"`
	MatchingDeclarations []ADDeclaredFileSet `json:"matching_declarations"`
	State string `json:"state"`
}

// ADSnapshotExclusionObservation preserves declarations from every observed
// writer, not only selected AD writers. Snapshot exclusions may affect
// source availability independently of which components we select.
type ADSnapshotExclusionObservation struct {
	WriterID string `json:"writer_id"`
	InstanceID string `json:"instance_id"`
	State string `json:"state"`
	FileSets []ad.VSSFileSet `json:"file_sets"`
}

// ADRecoveryScopeCandidate combines independently observed metadata. It is
// intentionally not a signed policy, consistent snapshot, or coverage proof.
type ADRecoveryScopeCandidate struct {
	ObservedUTC time.Time `json:"observed_utc"`
	WriterObservedUTC time.Time `json:"writer_observed_utc"`
	MetadataObservedUTC time.Time `json:"metadata_observed_utc"`
	Host ad.Identity `json:"host"`
	DomainSID string `json:"domain_sid"`
	Selection ad.ADSelection `json:"selection"`
	SelectedWriters []ad.VSSWriterObservation `json:"selected_writers"`
	SnapshotExclusionWriters []ADSnapshotExclusionObservation `json:"snapshot_exclusion_writers"`
	SnapshotExclusionState string `json:"snapshot_exclusion_state"`
	DeclaredSets []ADDeclaredFileSet `json:"declared_file_sets"`
	RootObservations []ADWriterPathObservation `json:"root_observations"`
	ObservedVolumes []string `json:"observed_root_volumes"`
	ConfiguredPaths []ADPathCorrelation `json:"configured_path_correlations"`
	DNSPartitionsExamined []string `json:"dns_partitions_examined"`
	DirectoryDNSZoneCount int `json:"directory_dns_zone_count"`
	Blockers []string `json:"blockers"`
	OutstandingGates []string `json:"outstanding_gates"`
	EvidenceSHA256 string `json:"evidence_sha256"`
	State string `json:"state"`
	AuthorizationState string `json:"authorization_state"`
	CaptureState string `json:"capture_state"`
}

// InspectADRecoveryScopeCandidate observes the live local DC once through
// each native discovery interface, without preparing a backup or reading
// protected file contents. Observation times are separate, not atomic.
func InspectADRecoveryScopeCandidate() (ADRecoveryScopeCandidate, error) {
	inventory, err := ad.DiscoverVSSComponents()
	if err != nil {
		return ADRecoveryScopeCandidate{}, err
	}
	meta, err := ad.DiscoverRecoveryMetadata()
	if err != nil {
		return ADRecoveryScopeCandidate{}, err
	}
	out, err := buildADRecoveryScopeCandidate(inventory, meta, expandSourcePath, resolveSource)
	if err != nil {
		return ADRecoveryScopeCandidate{}, err
	}
	out.ObservedUTC = time.Now().UTC()
	return out, nil
}

func buildADRecoveryScopeCandidate(inventory ad.VSSInventory, meta ad.RecoveryMetadata, expand func(string) (string, error), resolve func(string) (string, string, error)) (ADRecoveryScopeCandidate, error) {
	var out ADRecoveryScopeCandidate
	id := meta.Topology.Identity
	if id.DomainGUID == "" || id.Hostname == "" || id.DomainDNS == "" ||
		id.ForestDNS == "" || id.OSBuild == 0 || meta.Topology.DomainSID == "" ||
		!strings.EqualFold(id.DomainGUID, inventory.Host.DomainGUID) ||
		!strings.EqualFold(id.Hostname, inventory.Host.Hostname) ||
		!strings.EqualFold(id.DomainDNS, inventory.Host.DomainDNS) ||
		!strings.EqualFold(id.ForestDNS, inventory.Host.ForestDNS) ||
		id.OSBuild != inventory.Host.OSBuild {
		return out, fmt.Errorf("AD and VSS local identity observations disagree or are incomplete")
	}
	selection, err := ad.SelectADWriterCandidates(inventory)
	if err != nil {
		return out, err
	}
	out.Host = id
	out.DomainSID = meta.Topology.DomainSID
	out.Selection = selection
	out.WriterObservedUTC = inventory.ObservedUTC
	out.MetadataObservedUTC = meta.ObservedUTC
	out.DNSPartitionsExamined = append([]string{}, meta.DNSPartitionsExamined...)
	sort.Strings(out.DNSPartitionsExamined)
	out.DirectoryDNSZoneCount = len(meta.DirectoryDNSZones)
	out.Blockers = append([]string{}, selection.Blockers...)
	out.SelectedWriters = make([]ad.VSSWriterObservation, 0)
	out.SnapshotExclusionWriters = make([]ADSnapshotExclusionObservation, 0, len(inventory.Writers))
	out.SnapshotExclusionState = "observed_writers_enumerated_matching_unverified"
	out.DeclaredSets = make([]ADDeclaredFileSet, 0)
	out.RootObservations = make([]ADWriterPathObservation, 0)
	out.ObservedVolumes = make([]string, 0)
	out.ConfiguredPaths = make([]ADPathCorrelation, 0)
	out.OutstandingGates = []string{
		"snapshot_and_writer_exclusion_matching",
		"file_specification_matching_and_recursive_mount_coverage",
		"alternate_source_and_restore_mapping_review",
		"directory_dns_partition_completeness_and_server_configuration",
		"security_and_registry_restore_dependencies",
		"writer_health_and_consistent_capture",
		"destination_identity_and_signed_capture_authorization",
		"independent_key_custody_and_supported_restore_compatibility",
	}
	out.State = "candidate_only_coverage_unverified"
	out.AuthorizationState = "not_performed"
	out.CaptureState = "not_performed"
	selected := make(map[string]string)
	for _, w := range selection.Writers {
		selected[strings.ToLower(w.InstanceID)] = w.Reason
	}
	// Observe selected source declarations only; never scan unrelated writer
	// roots. Preserve the complete selected metadata, including exclusions.
	roots := make(map[string]ADWriterPathObservation)
	volumes := make(map[string]bool)
	add := func(w ad.VSSWriterObservation, ref *ad.VSSComponentRef, sets []ad.VSSFileSet) error {
		for _, set := range sets {
			if len(out.DeclaredSets) >= 65536 || set.Path == "" || set.Filespec == "" {
				return fmt.Errorf("invalid selected file set or declaration limit exceeded")
			}
			out.DeclaredSets = append(out.DeclaredSets, ADDeclaredFileSet{w.WriterID, w.InstanceID, ref, set})
			if _, ok := roots[set.Path]; !ok {
				if len(roots) >= 4096 {
					return fmt.Errorf("selected root limit exceeded")
				}
				p := observeADWriterRoot(set.Path, expand, resolve)
				roots[set.Path] = p
				if p.State != "root_volume_observed" {
					out.Blockers = append(out.Blockers, "unresolved selected source root: "+set.Path)
				} else {
					volumes[p.VolumeGUID] = true
				}
			}
		}
		return nil
	}
	for _, w := range inventory.Writers {
		state := w.Details.SnapshotExclusionsState
		out.SnapshotExclusionWriters = append(out.SnapshotExclusionWriters, ADSnapshotExclusionObservation{w.WriterID, w.InstanceID, state, w.Details.SnapshotExclusions})
		if state != "snapshot_exclusions_observed" {
			out.SnapshotExclusionState = "one_or_more_writers_not_observed"
			out.Blockers = append(out.Blockers, "snapshot exclusion declarations unavailable: "+w.WriterID+"/"+w.InstanceID)
		}
		if _, ok := selected[strings.ToLower(w.InstanceID)]; !ok {
			continue
		}
		out.SelectedWriters = append(out.SelectedWriters, w)
		if err := add(w, nil, w.Details.IncludeFileSets); err != nil {
			return out, err
		}
		for _, c := range w.Details.Components {
			ref := &ad.VSSComponentRef{WriterID: w.WriterID, InstanceID: w.InstanceID, LogicalPath: c.LogicalPath, Name: c.Name}
			if err := add(w, ref, c.FileSets); err != nil {
				return out, err
			}
		}
	}
	for _, p := range roots {
		out.RootObservations = append(out.RootObservations, p)
	}
	sort.Slice(out.RootObservations, func(i, j int) bool {
		return out.RootObservations[i].DeclaredPath < out.RootObservations[j].DeclaredPath
	})
	for v := range volumes {
		out.ObservedVolumes = append(out.ObservedVolumes, v)
	}
	sort.Strings(out.ObservedVolumes)
	// Configuration paths are separate observations, not extra included files.
	type configured struct {
		role, value, writerReason string
		databaseFile bool
	}
	configs := make([]configured, 0, 6)
	for _, name := range []string{"DSA Database file", "Database log files path", "DSA Working Directory"} {
		p, ok := meta.NTDSPaths[name]
		if !ok || p.Value == "" || (p.Kind != "REG_SZ" && p.Kind != "REG_EXPAND_SZ") {
			out.Blockers = append(out.Blockers, "missing or invalid NTDS configuration: "+name)
			continue
		}
		configs = append(configs, configured{name, p.Value, "ntds", name == "DSA Database file"})
	}
	if !meta.SYSVOLSubscription.Enabled || meta.SYSVOLSubscription.RootPath == "" {
		out.Blockers = append(out.Blockers, "enabled DFSR SYSVOL root not observed")
	} else {
		configs = append(configs, configured{"dfsr_sysvol_root", meta.SYSVOLSubscription.RootPath, "dfsr_sysvol_candidate", false})
	}
	for _, name := range []string{"SYSVOL", "NETLOGON"} {
		found := false
		for _, share := range meta.Shares {
			if strings.EqualFold(share.Name, name) && share.Path != "" {
				if found {
					return out, fmt.Errorf("duplicate local share %s", name)
				}
				found = true
				configs = append(configs, configured{"share_"+name, share.Path, "dfsr_sysvol_candidate", false})
			}
		}
		if !found {
			out.Blockers = append(out.Blockers, "missing local share "+name)
		}
	}
	for _, c := range configs {
		p := observeADWriterRoot(c.value, expand, resolve)
		correlation := ADPathCorrelation{Role: c.role, Path: p, State: "no_related_declared_root", MatchingDeclarations: make([]ADDeclaredFileSet, 0)}
		if p.State != "root_volume_observed" {
			correlation.State = "configured_path_unresolved"
		} else {
			for _, declaration := range out.DeclaredSets {
				if selected[strings.ToLower(declaration.InstanceID)] != c.writerReason {
					continue
				}
				root := roots[declaration.Set.Path]
				if root.State != "root_volume_observed" || root.VolumeGUID != p.VolumeGUID {
					continue
				}
				target := p.ResolvedPath
				if c.databaseFile {
					target = filepath.Dir(target)
				}
				if rootRelated(root.ResolvedPath, target, declaration.Set.Recursive) {
					correlation.MatchingDeclarations = append(correlation.MatchingDeclarations, declaration)
				}
			}
			if len(correlation.MatchingDeclarations) > 0 {
				correlation.State = "related_declared_root_observed_files_unverified"
			}
		}
		if len(correlation.MatchingDeclarations) == 0 {
			out.Blockers = append(out.Blockers, c.role+": "+correlation.State)
		}
		out.ConfiguredPaths = append(out.ConfiguredPaths, correlation)
	}
	if len(out.Blockers) > 0 {
		out.State = "candidate_blocked"
	}
	// Digest the exact evidence projection, including native instance IDs.
	// This is not a stable cross-session authorization scope. Exclude
	// observation times and diagnostics only; never treat a digest as approval.
	out.EvidenceSHA256, err = adCandidateEvidenceDigest(out)
	if err != nil {
		return ADRecoveryScopeCandidate{}, err
	}
	return out, nil
}

// rootRelated is a conservative segment-boundary relation of normalized
// native paths. It does not evaluate wildcard, exclusion, or NTFS semantics.
// Preserve case in the suffix: case-sensitive directories can exist.
func rootRelated(root, target string, recursive bool) bool {
	rg, er := guidRoot(root)
	tg, et := guidRoot(target)
	if er != nil || et != nil || rg != tg {
		return false
	}
	r := strings.TrimRight(root[49:], "\\")
	t := strings.TrimRight(target[49:], "\\")
	if r == t {
		return true
	}
	return recursive && (r == "" || strings.HasPrefix(t, r+"\\"))
}

func adCandidateEvidenceDigest(out ADRecoveryScopeCandidate) (string, error) {
	// Copy slices before excluding diagnostic strings. Preserve native
	// metadata ordering; the digest binds this exact observation projection.
	out.ObservedUTC = time.Time{}
	out.WriterObservedUTC = time.Time{}
	out.MetadataObservedUTC = time.Time{}
	out.Host.ObservedUTC = time.Time{}
	out.EvidenceSHA256 = ""
	out.RootObservations = append([]ADWriterPathObservation(nil), out.RootObservations...)
	for i := range out.RootObservations {
		out.RootObservations[i].Diagnostic = ""
	}
	out.ConfiguredPaths = append([]ADPathCorrelation(nil), out.ConfiguredPaths...)
	for i := range out.ConfiguredPaths {
		out.ConfiguredPaths[i].Path.Diagnostic = ""
	}
	b, err := json.Marshal(struct {
		Schema string `json:"schema"`
		Evidence ADRecoveryScopeCandidate `json:"evidence"`
	}{"guidon.ad_scope_evidence.v1", out})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b)), nil
}
