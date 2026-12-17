// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"sort"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADSystemStateCriticalVolumePlan correlates live observations only.
// It does not grant access to a disk or define the bytes of a backup.
type ADSystemStateCriticalVolumePlan struct {
	SystemState                       ADSystemStatePlan          `json:"system_state"`
	ObservedUTC                       time.Time                  `json:"observed_utc"`
	OSDirectory                       ADWriterPathObservation    `json:"os_directory"`
	OSVolumeState                     string                     `json:"os_volume_state"`
	Volumes                           []ADCriticalVolumeCoverage `json:"volumes"`
	DiskLayouts                       []ADCriticalDiskLayout     `json:"disk_layouts"`
	SourceRoots                       int                        `json:"source_roots"`
	UnresolvedSourceRoots             int                        `json:"unresolved_source_roots"`
	SourceVolumesOutsideCritical      []string                   `json:"source_volumes_outside_critical"`
	PartitionIdentityMatches          int                        `json:"partition_identity_matches"`
	CriticalVolumesWithoutSourceRoots int                        `json:"critical_volumes_without_source_roots"`
	VolumesWithoutDriveLetter         int                        `json:"volumes_without_drive_letter"`
	State                             string                     `json:"state"`
	CoverageState                     string                     `json:"coverage_state"`
	CaptureState                      string                     `json:"capture_state"`
	AuthorizationState                string                     `json:"authorization_state"`
	Blockers                          []string                   `json:"blockers"`
}

// ADCriticalVolumeCoverage describes the WSB/ASR identity and subsequent
// native observations. SourceRootCount is neither a file nor a volume image.
type ADCriticalVolumeCoverage struct {
	ADSystemStateCriticalVolume
	Metadata             ADCriticalVolumeMetadata `json:"metadata"`
	DriveLetterState     string                   `json:"drive_letter_state"`
	OSVolumeState        string                   `json:"os_volume_state"`
	SourceRootCount      int                      `json:"source_root_count"`
	SourceRootState      string                   `json:"source_root_state"`
	Extent               *ADCriticalVolumeExtent  `json:"extent,omitempty"`
	ExtentState          string                   `json:"extent_state"`
	Partition            *ADCriticalDiskPartition `json:"partition,omitempty"`
	PartitionState       string                   `json:"partition_state"`
	PartitionStyle       string                   `json:"partition_style,omitempty"`
	Diagnostics          []string                 `json:"diagnostics"`
	CaptureCoverageState string                   `json:"capture_coverage_state"`
}

// InspectADSystemStateCriticalVolumePlan reuses the same writer/critical
// volume/file planner observations, then queries only the WSB critical
// volumes and their validated disk identities. It never requests a snapshot,
// reads disk payload, adds components or changes the capture policy.
func InspectADSystemStateCriticalVolumePlan() (ADSystemStateCriticalVolumePlan, error) {
	inventory, err := ad.DiscoverVSSComponents()
	if err != nil {
		return ADSystemStateCriticalVolumePlan{}, err
	}
	return inspectADSystemStateCriticalVolumePlan(inventory)
}

// Reuse the same already-observed writer inventory when the caller also
// needs a capability review within the native VSS requester lifetime.
func inspectADSystemStateCriticalVolumePlan(inventory ad.VSSInventory) (ADSystemStateCriticalVolumePlan, error) {
	_, out, err := inspectADSystemStateFileAndCriticalPlan(inventory)
	return out, err
}

// Reuse the same observed writer and critical-volume census in both plans.
func inspectADSystemStateFileAndCriticalPlan(inventory ad.VSSInventory) (ADSystemStateFilePlan, ADSystemStateCriticalVolumePlan, error) {
	critical, err := providerCriticalVolumes()
	if err != nil {
		return ADSystemStateFilePlan{}, ADSystemStateCriticalVolumePlan{}, err
	}
	filePlan, err := buildADSystemStateFilePlan(inventory, critical, time.Now().UTC(),
		expandSourcePath, resolveSource, enumerateADMountedFolders)
	if err != nil {
		return filePlan, ADSystemStateCriticalVolumePlan{}, err
	}
	filePlan.ObservedUTC = time.Now().UTC()
	out, err := buildADSystemStateCriticalVolumePlan(filePlan, observeADOperatingSystemDirectory(),
		readADCriticalVolumeMetadata, readSingleDiskExtent, readADCriticalDiskLayout)
	if err == nil {
		out.ObservedUTC = time.Now().UTC()
	}
	return filePlan, out, err
}

// Observe the directory supplied by Windows rather than assuming C: is
// the operating-system volume. This metadata observation is independently
// resolved and remains distinct from WSB critical and ASR boot identities.
func observeADOperatingSystemDirectory() ADWriterPathObservation {
	path, err := windowsDirectory()
	if err != nil {
		return ADWriterPathObservation{State: "root_unresolved", Diagnostic: err.Error()}
	}
	return observeADWriterRoot(path, func(p string) (string, error) { return p, nil },
		func(p string) (string, string, error) {
			if err := validateSystemStateFileRoot(p); err != nil {
				return "", "", err
			}
			return resolveSource(p)
		})
}

func buildADSystemStateCriticalVolumePlan(filePlan ADSystemStateFilePlan, osDir ADWriterPathObservation,
	metadata func(string) ADCriticalVolumeMetadata, extent func(string) (ADCriticalVolumeExtent, error),
	layout func(uint32) (ADCriticalDiskLayout, error)) (ADSystemStateCriticalVolumePlan, error) {
	out := ADSystemStateCriticalVolumePlan{
		SystemState: filePlan.SystemState, OSDirectory: osDir, OSVolumeState: "os_volume_unresolved",
		Volumes: []ADCriticalVolumeCoverage{}, DiskLayouts: []ADCriticalDiskLayout{},
		SourceRoots: filePlan.SourceRoots, UnresolvedSourceRoots: filePlan.UnresolvedSourceRoots,
		SourceVolumesOutsideCritical: append([]string{}, filePlan.SourceVolumesOutsideCritical...),
		State: "system_state_critical_volume_plan_review_required", CoverageState: "not_established",
		CaptureState: "not_performed", AuthorizationState: "not_performed",
	}
	blockers := map[string]bool{"critical_volume_capture_not_established": true,
		"critical_volume_restore_behavior_unverified": true}
	for _, b := range filePlan.Blockers {
		blockers[b] = true
	}
	critical := filePlan.SystemState.CriticalVolumes
	if len(critical) == 0 || len(critical) > 256 {
		return out, fmt.Errorf("invalid critical volume inventory")
	}
	seen := map[string]bool{}
	for _, v := range critical {
		g, err := guidRoot(v.VolumeGUID)
		if err != nil || g != v.VolumeGUID || len(g) != 49 || seen[g] {
			return out, fmt.Errorf("invalid or duplicate critical volume identity")
		}
		seen[g] = true
	}
	roots := map[string]int{}
	totalRoots, unresolved := 0, 0
	for _, r := range filePlan.Roots {
		if !r.Source {
			continue
		}
		totalRoots++
		if r.State != "root_volume_observed" {
			unresolved++
			continue
		}
		g, err := guidRoot(r.ResolvedPath)
		if err != nil || g != r.VolumeGUID {
			return out, fmt.Errorf("inconsistent observed source root identity")
		}
		roots[g]++
	}
	if totalRoots != out.SourceRoots || unresolved != out.UnresolvedSourceRoots {
		return out, fmt.Errorf("inconsistent source root accounting")
	}
	if osDir.State == "root_volume_observed" {
		g, err := guidRoot(osDir.ResolvedPath)
		if err != nil || g != osDir.VolumeGUID {
			return out, fmt.Errorf("inconsistent operating-system volume identity")
		}
		out.OSVolumeState = "os_volume_not_in_critical_inventory"
		if seen[g] {
			out.OSVolumeState = "os_volume_in_critical_inventory"
		}
	}
	if out.OSVolumeState != "os_volume_in_critical_inventory" {
		blockers["critical_volume_os_identity_requires_review"] = true
	}
	// Each disk is queried at most once and only after a fresh single
	// extent agrees with the prior WSB-bound disk number. Do not enumerate
	// other ASR disks or use mismatched extent identities to expand scope.
	type diskResult struct {
		value ADCriticalDiskLayout
		err error
	}
	disks := map[uint32]diskResult{}
	for _, v := range critical {
		row := ADCriticalVolumeCoverage{
			ADSystemStateCriticalVolume: v, Metadata: metadata(v.VolumeGUID),
			DriveLetterState: "drive_letter_state_unverified",
			OSVolumeState: "os_volume_relationship_unverified",
			SourceRootCount: roots[v.VolumeGUID],
			SourceRootState: "ordinary_source_roots_observed_volume_coverage_unverified",
			ExtentState: "extent_unavailable", PartitionState: "partition_identity_unestablished",
			Diagnostics: []string{}, CaptureCoverageState: "not_established",
		}
		if osDir.State == "root_volume_observed" {
			row.OSVolumeState = "not_observed_os_directory_volume"
			if osDir.VolumeGUID == v.VolumeGUID {
				row.OSVolumeState = "observed_os_directory_volume"
			}
		}
		if row.SourceRootCount == 0 {
			row.SourceRootState = "no_ordinary_source_root_volume_coverage_unverified"
			out.CriticalVolumesWithoutSourceRoots++
			blockers["critical_volume_without_ordinary_source_roots"] = true
		}
		if row.Metadata.MountPathState == "mount_paths_observed" {
			row.DriveLetterState = "no_drive_letter_observed"
			for _, path := range row.Metadata.MountPaths {
				if len(path) == 3 {
					row.DriveLetterState = "drive_letter_observed"
					break
				}
			}
			if row.DriveLetterState == "no_drive_letter_observed" {
				out.VolumesWithoutDriveLetter++
			}
		} else {
			blockers["critical_volume_mount_paths_unavailable"] = true
		}
		if row.Metadata.FileSystemState != "file_system_observed" || row.Metadata.FileSystem == nil {
			blockers["critical_volume_filesystem_metadata_unavailable"] = true
		}
		if row.Metadata.SpaceState != "space_observed" || row.Metadata.Space == nil {
			blockers["critical_volume_capacity_metadata_unavailable"] = true
		}
		e, err := extent(v.VolumeGUID)
		switch {
		case err != nil:
			row.Diagnostics = append(row.Diagnostics, err.Error())
			blockers["critical_volume_extent_unavailable"] = true
		case !validADPartitionRange(e.StartingOffset, e.LengthBytes):
			row.ExtentState = "extent_invalid"
			blockers["critical_volume_extent_identity_requires_review"] = true
		case e.DiskNumber != v.DiskNumber:
			row.Extent = &e
			row.ExtentState = "disk_number_mismatch"
			blockers["critical_volume_extent_identity_requires_review"] = true
		default:
			row.Extent = &e
			row.ExtentState = "single_extent_disk_identity_matched"
			d, exists := disks[e.DiskNumber]
			if !exists {
				d.value, d.err = layout(e.DiskNumber)
				if d.err == nil && d.value.DiskNumber != e.DiskNumber {
					d.err = fmt.Errorf("disk layout returned unexpected disk identity")
				}
				disks[e.DiskNumber] = d
				if d.err == nil {
					out.DiskLayouts = append(out.DiskLayouts, d.value)
				}
			}
			if d.err != nil {
				row.PartitionState = "disk_layout_unavailable"
				row.Diagnostics = append(row.Diagnostics, d.err.Error())
				blockers["critical_volume_disk_layout_unavailable"] = true
			} else {
				row.PartitionStyle = d.value.Style
				row.Partition, row.PartitionState = correlateADCriticalPartition(e, d.value)
				if row.PartitionState == "partition_extent_identity_matched" {
					out.PartitionIdentityMatches++
				} else {
					blockers["critical_volume_partition_identity_requires_review"] = true
				}
			}
		}
		out.Volumes = append(out.Volumes, row)
	}
	// Separate WSB volume GUIDs must not be promoted as independent
	// partition coverage when they resolve to the same physical extent.
	matchedExtents := map[ADCriticalVolumeExtent][]int{}
	for i, row := range out.Volumes {
		if row.PartitionState == "partition_extent_identity_matched" && row.Extent != nil {
			matchedExtents[*row.Extent] = append(matchedExtents[*row.Extent], i)
		}
	}
	for _, indexes := range matchedExtents {
		if len(indexes) > 1 {
			for _, i := range indexes {
				out.Volumes[i].PartitionState = "critical_volume_extent_identity_ambiguous"
				out.PartitionIdentityMatches--
			}
			blockers["critical_volume_partition_identity_requires_review"] = true
		}
	}
	sort.Slice(out.Volumes, func(i, j int) bool { return out.Volumes[i].VolumeGUID < out.Volumes[j].VolumeGUID })
	sort.Slice(out.DiskLayouts, func(i, j int) bool { return out.DiskLayouts[i].DiskNumber < out.DiskLayouts[j].DiskNumber })
	for b := range blockers {
		out.Blockers = append(out.Blockers, b)
	}
	sort.Strings(out.Blockers)
	return out, nil
}
