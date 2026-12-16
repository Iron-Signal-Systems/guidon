// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/binary"
	"fmt"
	"slices"
	"syscall"
	"testing"
)

const (
	adTestReservedStart uint64 = 1 << 20
	adTestReservedLength uint64 = 500 << 20
	adTestOSStart uint64 = adTestReservedStart + adTestReservedLength
	adTestOSLength uint64 = 256 << 30
)

// The fixture uses explicit SDK offsets rather than serializing the report
// types, so it exercises the native wire-layout parser independently.
func adTestDiskLayoutMBR() []byte {
	b := make([]byte, 48+4*144)
	binary.LittleEndian.PutUint32(b[4:8], 4)
	binary.LittleEndian.PutUint32(b[8:12], 0x12345678)
	for i, pair := range [][2]uint64{{adTestReservedStart, adTestReservedLength}, {adTestOSStart, adTestOSLength}} {
		p := b[48+i*144:48+(i+1)*144]
		binary.LittleEndian.PutUint64(p[8:16], pair[0])
		binary.LittleEndian.PutUint64(p[16:24], pair[1])
		binary.LittleEndian.PutUint32(p[24:28], uint32(i+1))
		p[32], p[34] = 7, 1
		if i == 0 {
			p[33] = 1
		}
	}
	return b
}

func adTestDiskLayoutGPT() []byte {
	b := make([]byte, 48+2*144)
	binary.LittleEndian.PutUint32(b[:4], 1)
	binary.LittleEndian.PutUint32(b[4:8], 2)
	copy(b[8:24], []byte{0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00})
	binary.LittleEndian.PutUint64(b[24:32], adTestReservedStart)
	binary.LittleEndian.PutUint64(b[32:40], adTestReservedLength+adTestOSLength)
	binary.LittleEndian.PutUint32(b[40:44], 128)
	for i, pair := range [][2]uint64{{adTestReservedStart, adTestReservedLength}, {adTestOSStart, adTestOSLength}} {
		p := b[48+i*144:48+(i+1)*144]
		binary.LittleEndian.PutUint32(p[:4], 1)
		binary.LittleEndian.PutUint64(p[8:16], pair[0])
		binary.LittleEndian.PutUint64(p[16:24], pair[1])
		binary.LittleEndian.PutUint32(p[24:28], uint32(i+1))
		p[48] = byte(i+1)
		if i == 0 {
			// EFI system partition type, native Windows GUID byte order.
			copy(p[32:48], []byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b})
		} else {
			copy(p[32:48], []byte{0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7})
		}
	}
	return b
}

func TestADCriticalVolumeExtentGeometry(t *testing.T) {
	var b [32]byte
	binary.LittleEndian.PutUint32(b[:4], 1)
	binary.LittleEndian.PutUint32(b[8:12], 4)
	binary.LittleEndian.PutUint64(b[16:24], 1048576)
	binary.LittleEndian.PutUint64(b[24:32], 524288000)
	got, err := decodeSingleDiskExtent(b[:], 32)
	if err != nil || got.DiskNumber != 4 || got.StartingOffset != 1048576 || got.LengthBytes != 524288000 {
		t.Fatalf("native extent geometry mismatch: %+v %v", got, err)
	}
	disk, err := decodeExtent(b[:], 32)
	if err != nil || disk != got.DiskNumber {
		t.Fatal("existing single-disk caller behavior changed")
	}
	binary.LittleEndian.PutUint64(b[16:24], ^uint64(0))
	if _, err := decodeSingleDiskExtent(b[:], 32); err == nil {
		t.Fatal("negative native extent accepted")
	}
}

func TestADCriticalDiskLayout(t *testing.T) {
	mbr := adTestDiskLayoutMBR()
	got, err := decodeADCriticalDiskLayout(0, mbr, uint32(len(mbr)))
	if err != nil || got.Style != "mbr" || got.NativePartitionCount != 4 || len(got.Partitions) != 2 ||
		got.MBRSignature == nil || *got.MBRSignature != 0x12345678 {
		t.Fatalf("MBR layout mismatch: %+v %v", got, err)
	}
	extent := ADCriticalVolumeExtent{DiskNumber: 0, StartingOffset: adTestReservedStart, LengthBytes: adTestReservedLength}
	p, state := correlateADCriticalPartition(extent, got)
	if state != "partition_extent_identity_matched" || p == nil || p.PartitionNumber != 1 ||
		p.MBRBootIndicator == nil || !*p.MBRBootIndicator || p.MBRType == nil || *p.MBRType != 7 {
		t.Fatalf("MBR exact match mismatch: %+v %s", p, state)
	}
	gpt := adTestDiskLayoutGPT()
	got, err = decodeADCriticalDiskLayout(0, gpt, uint32(len(gpt)))
	if err != nil || got.Style != "gpt" || got.GPTDiskID != "11223344-5566-7788-99aa-bbccddeeff00" || len(got.Partitions) != 2 {
		t.Fatalf("GPT layout mismatch: %+v %v", got, err)
	}
	p, state = correlateADCriticalPartition(extent, got)
	if state != "partition_extent_identity_matched" || p == nil || p.GPTPartitionType != "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" ||
		p.GPTPartitionID != "00000001-0000-0000-0000-000000000000" {
		t.Fatalf("GPT exact match mismatch: %+v %s", p, state)
	}
	raw := make([]byte, 48)
	binary.LittleEndian.PutUint32(raw[:4], 2)
	got, err = decodeADCriticalDiskLayout(0, raw, uint32(len(raw)))
	if err != nil || got.Style != "raw" {
		t.Fatalf("raw layout observation mismatch: %+v %v", got, err)
	}
	if p, _ := correlateADCriticalPartition(extent, got); p != nil {
		t.Fatal("raw layout established a partition identity")
	}
	t.Log("CRITICAL_DISK_LAYOUT_FIXTURE_PASS mbr=true gpt=true raw_held=true exact_extent_only=true")
}

// The two decoders share native buffer bounds and query code. Preserve
// existing capture-layout identity and geometry for the ordinary cases,
// without importing AD observation disposition into the capture contract.
func TestADCriticalSharedLayoutDecoder(t *testing.T) {
	for _, b := range [][]byte{adTestDiskLayoutMBR(), adTestDiskLayoutGPT()} {
		capture, err := decodeLayout(0, b)
		if err != nil {
			t.Fatal(err)
		}
		observed, err := decodeADCriticalDiskLayout(0, b, uint32(len(b)))
		if err != nil || len(capture.Partitions) != len(observed.Partitions) ||
			capture.DiskNumber != observed.DiskNumber {
			t.Fatalf("shared layout decode mismatch: %+v %+v %v", capture, observed, err)
		}
		for i, p := range capture.Partitions {
			q := observed.Partitions[i]
			if p.Number != q.PartitionNumber || p.Offset != q.StartingOffset || p.Length != q.LengthBytes {
				t.Fatal("existing capture-layout geometry changed")
			}
			if capture.Style == "GPT" && (p.PartitionID != q.GPTPartitionID || p.TypeID != q.GPTPartitionType) {
				t.Fatal("existing GPT partition identity changed")
			}
		}
	}
}

func TestADCriticalDiskLayoutRefusals(t *testing.T) {
	for _, change := range []func([]byte) uint32{
		func(b []byte) uint32 { return 47 },
		func(b []byte) uint32 { return uint32(len(b)-1) },
		func(b []byte) uint32 { return uint32(len(b)+1) },
		func(b []byte) uint32 { binary.LittleEndian.PutUint32(b[4:8], maxPartitions+1); return uint32(len(b)) },
		func(b []byte) uint32 { binary.LittleEndian.PutUint64(b[48+16:48+24], ^uint64(0)); return uint32(len(b)) },
		func(b []byte) uint32 { b[48+33] = 2; return uint32(len(b)) },
		func(b []byte) uint32 { binary.LittleEndian.PutUint32(b[48+144+24:48+144+28], 1); return uint32(len(b)) },
	} {
		b := adTestDiskLayoutMBR()
		if _, err := decodeADCriticalDiskLayout(0, b, change(b)); err == nil {
			t.Fatal("malformed disk layout accepted")
		}
	}
	gpt := adTestDiskLayoutGPT()
	copy(gpt[48+144+48:48+144+64], gpt[48+48:48+64])
	if _, err := decodeADCriticalDiskLayout(0, gpt, uint32(len(gpt))); err == nil {
		t.Fatal("duplicate GPT partition ID accepted")
	}
	b := adTestDiskLayoutMBR()
	got, err := decodeADCriticalDiskLayout(0, b, uint32(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	extent := ADCriticalVolumeExtent{DiskNumber: 0, StartingOffset: adTestReservedStart, LengthBytes: adTestReservedLength}
	for _, bad := range []ADCriticalVolumeExtent{
		{DiskNumber: 1, StartingOffset: extent.StartingOffset, LengthBytes: extent.LengthBytes},
		{DiskNumber: 0, StartingOffset: extent.StartingOffset+1, LengthBytes: extent.LengthBytes-1},
		{DiskNumber: 0, StartingOffset: extent.StartingOffset, LengthBytes: 0},
	} {
		if p, _ := correlateADCriticalPartition(bad, got); p != nil {
			t.Fatal("mismatched extent established a partition")
		}
	}
	got.Partitions[1].StartingOffset = extent.StartingOffset+1
	if p, _ := correlateADCriticalPartition(extent, got); p != nil {
		t.Fatal("overlapping disk partition was not held")
	}
	// A dynamic partition may be observed, but never promoted to a
	// supported partition identity through an exact extent alone.
	b = adTestDiskLayoutMBR()
	b[48+32] = 0x42
	got, err = decodeADCriticalDiskLayout(0, b, uint32(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if _, state := correlateADCriticalPartition(extent, got); state != "partition_identity_requires_review" {
		t.Fatal("dynamic partition accepted as ordinary")
	}
}

func TestADCriticalVolumeMountPaths(t *testing.T) {
	empty, err := decodeADCriticalVolumeMountPaths([]uint16{0}, 1)
	if err != nil || len(empty) != 0 {
		t.Fatal("unlettered volume could not be represented")
	}
	makeList := func(paths ...string) []uint16 {
		var b []uint16
		for _, path := range paths {
			u, err := syscall.UTF16FromString(path)
			if err != nil { t.Fatal(err) }
			b = append(b, u...)
		}
		return append(b, 0)
	}
	list := makeList(`C:\`, `D:\mount\`)
	paths, err := decodeADCriticalVolumeMountPaths(list, uint32(len(list)))
	if err != nil || !slices.Equal(paths, []string{`C:\`, `D:\mount\`}) {
		t.Fatalf("complete mount paths mismatch: %v %v", paths, err)
	}
	for _, b := range [][]uint16{
		list[:len(list)-1], makeList(`C:\`, `c:\`), makeList(`\\server\share\`),
		append(makeList(`C:\`), 1, 0), {0, 1, 0}, {},
	} {
		if _, err := decodeADCriticalVolumeMountPaths(b, uint32(len(b))); err == nil {
			t.Fatal("invalid mount-path list accepted")
		}
	}
}

func adCriticalPlanFixture(t *testing.T) (ADSystemStateFilePlan, ADWriterPathObservation) {
	t.Helper()
	in, critical, now := systemStatePlanFixture()
	plan, err := buildADSystemStatePlan(in, critical, now)
	if err != nil {
		t.Fatal(err)
	}
	filePlan := ADSystemStateFilePlan{SystemState: plan, SourceRoots: 2,
		Roots: []ADSystemStateFileRoot{
			{ADWriterPathObservation: ADWriterPathObservation{DeclaredPath: `C:\Windows`, ResolvedPath: systemPlanOS+"Windows", VolumeGUID: systemPlanOS, State: "root_volume_observed"}, Source: true},
			{ADWriterPathObservation: ADWriterPathObservation{DeclaredPath: `C:\System`, ResolvedPath: systemPlanOS+"System", VolumeGUID: systemPlanOS, State: "root_volume_observed"}, Source: true},
			// An exclusion-only observation must not count as ordinary
			// source-root evidence for the reserved volume.
			{ADWriterPathObservation: ADWriterPathObservation{DeclaredPath: systemPlanReserved, ResolvedPath: systemPlanReserved, VolumeGUID: systemPlanReserved, State: "root_volume_observed"}, Exclusion: true},
		},
		Blockers: plan.Blockers,
	}
	os := ADWriterPathObservation{DeclaredPath: `C:\Windows`, ResolvedPath: systemPlanOS+"Windows", VolumeGUID: systemPlanOS, State: "root_volume_observed"}
	return filePlan, os
}

func adCriticalFixtureMetadata(volume string) ADCriticalVolumeMetadata {
	m := ADCriticalVolumeMetadata{FileSystemState: "file_system_observed",
		FileSystem: &ADCriticalVolumeFileSystem{Name: "NTFS", SerialNumber: 123},
		SpaceState: "space_observed", Space: &ADCriticalVolumeSpace{CallerCapacityBytes: 1000, TotalFreeBytes: 2000, CallerFreeBytes: 500},
		MountPathState: "mount_paths_observed", MountPaths: []string{}}
	if volume == systemPlanOS {
		m.MountPaths = []string{`C:\`}
	}
	return m
}

func adCriticalFixtureExtent(volume string) (ADCriticalVolumeExtent, error) {
	switch volume {
	case systemPlanReserved:
		return ADCriticalVolumeExtent{DiskNumber: 0, StartingOffset: adTestReservedStart, LengthBytes: adTestReservedLength}, nil
	case systemPlanOS:
		return ADCriticalVolumeExtent{DiskNumber: 0, StartingOffset: adTestOSStart, LengthBytes: adTestOSLength}, nil
	default:
		return ADCriticalVolumeExtent{}, fmt.Errorf("unexpected volume")
	}
}

func TestADSystemStateCriticalVolumePlan(t *testing.T) {
	filePlan, os := adCriticalPlanFixture(t)
	calls := 0
	layout := func(disk uint32) (ADCriticalDiskLayout, error) {
		calls++
		if disk != 0 { t.Fatal("unexpected disk queried") }
		b := adTestDiskLayoutMBR()
		return decodeADCriticalDiskLayout(disk, b, uint32(len(b)))
	}
	got, err := buildADSystemStateCriticalVolumePlan(filePlan, os, adCriticalFixtureMetadata, adCriticalFixtureExtent, layout)
	if err != nil || len(got.Volumes) != 2 || len(got.DiskLayouts) != 1 || calls != 1 ||
		got.PartitionIdentityMatches != 2 || got.CriticalVolumesWithoutSourceRoots != 1 ||
		got.VolumesWithoutDriveLetter != 1 || got.OSVolumeState != "os_volume_in_critical_inventory" ||
		got.SourceRoots != 2 || got.CoverageState != "not_established" || got.CaptureState != "not_performed" ||
		got.AuthorizationState != "not_performed" || !slices.Contains(got.Blockers, "critical_volume_capture_not_established") {
		t.Fatalf("critical volume coverage mismatch: %+v %v", got, err)
	}
	for _, v := range got.Volumes {
		if v.CaptureCoverageState != "not_established" || v.PartitionState != "partition_extent_identity_matched" || v.Partition == nil {
			t.Fatalf("critical volume was incorrectly authorized or unmatched: %+v", v)
		}
		switch v.VolumeGUID {
		case systemPlanReserved:
			if v.SourceRootCount != 0 || v.DriveLetterState != "no_drive_letter_observed" || v.Partition.PartitionNumber != 1 {
				t.Fatal("unlettered critical volume misreported")
			}
		case systemPlanOS:
			if v.SourceRootCount != 2 || v.OSVolumeState != "observed_os_directory_volume" || v.Partition.PartitionNumber != 2 {
				t.Fatal("OS volume relationship mismatch")
			}
		}
	}
	t.Log("CRITICAL_VOLUME_PLAN_FIXTURE_PASS critical_volumes=2 matched_partitions=2 unique_disks=1 without_source_roots=1 unlettered=1 coverage_unverified=true")
}

func TestADSystemStateCriticalVolumeRefusals(t *testing.T) {
	filePlan, os := adCriticalPlanFixture(t)
	got, err := buildADSystemStateCriticalVolumePlan(filePlan, os, func(volume string) ADCriticalVolumeMetadata {
		return ADCriticalVolumeMetadata{FileSystemState:"file_system_unavailable", SpaceState:"space_unavailable", MountPathState:"mount_paths_unavailable"}
	}, func(volume string) (ADCriticalVolumeExtent, error) {
		e, err := adCriticalFixtureExtent(volume)
		if volume == systemPlanReserved { e.DiskNumber = 99 }
		return e, err
	}, func(disk uint32) (ADCriticalDiskLayout, error) {
		if disk != 0 { t.Fatal("mismatched disk reached layout query") }
		return ADCriticalDiskLayout{}, fmt.Errorf("layout unavailable")
	})
	if err != nil || got.PartitionIdentityMatches != 0 || got.VolumesWithoutDriveLetter != 0 ||
		!slices.Contains(got.Blockers, "critical_volume_extent_identity_requires_review") ||
		!slices.Contains(got.Blockers, "critical_volume_disk_layout_unavailable") ||
		!slices.Contains(got.Blockers, "critical_volume_filesystem_metadata_unavailable") {
		t.Fatalf("unavailable or mismatched metadata misreported: %+v %v", got, err)
	}
	// Two volume GUIDs resolving to the identical extent do not establish
	// two independent partition identities.
	got, err = buildADSystemStateCriticalVolumePlan(filePlan, os, adCriticalFixtureMetadata,
		func(string) (ADCriticalVolumeExtent, error) { return adCriticalFixtureExtent(systemPlanOS) },
		func(disk uint32) (ADCriticalDiskLayout, error) {
			b := adTestDiskLayoutMBR()
			return decodeADCriticalDiskLayout(disk, b, uint32(len(b)))
		})
	if err != nil || got.PartitionIdentityMatches != 0 ||
		!slices.Contains(got.Blockers, "critical_volume_partition_identity_requires_review") {
		t.Fatalf("duplicate extent promoted to distinct partition identity: %+v %v", got, err)
	}
	for _, v := range got.Volumes {
		if v.PartitionState != "critical_volume_extent_identity_ambiguous" {
			t.Fatal("duplicate critical extent not held")
		}
	}
	filePlan.SystemState.CriticalVolumes = append(filePlan.SystemState.CriticalVolumes, filePlan.SystemState.CriticalVolumes[0])
	if _, err := buildADSystemStateCriticalVolumePlan(filePlan, os, nil, nil, nil); err == nil {
		t.Fatal("duplicate critical volume inventory accepted")
	}
}

func TestADNativeCriticalVolumeMetadata(t *testing.T) {
	// Query the test host's native OS directory identity and current volume
	// metadata only. The elevated DC16 discovery validates disk layouts.
	os := observeADOperatingSystemDirectory()
	if os.State != "root_volume_observed" || os.VolumeGUID == "" {
		t.Fatalf("native OS directory volume unavailable: %+v", os)
	}
	meta := readADCriticalVolumeMetadata(os.VolumeGUID)
	if meta.FileSystemState != "file_system_observed" || meta.FileSystem == nil || meta.FileSystem.Name == "" ||
		meta.SpaceState != "space_observed" || meta.Space == nil || meta.MountPathState != "mount_paths_observed" {
		t.Fatalf("native OS volume metadata unavailable: %+v", meta)
	}
	e, err := readSingleDiskExtent(os.VolumeGUID)
	if err != nil || !validADPartitionRange(e.StartingOffset, e.LengthBytes) {
		t.Fatalf("native OS disk extent unavailable: %+v %v", e, err)
	}
	t.Logf("NATIVE_CRITICAL_VOLUME_METADATA_PASS fs=%s disk=%d extent_bytes=%d mount_paths=%d", meta.FileSystem.Name, e.DiskNumber, e.LengthBytes, len(meta.MountPaths))
}
