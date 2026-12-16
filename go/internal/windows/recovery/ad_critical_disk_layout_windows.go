// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"syscall"
)

// Windows SDK winioctl.h, AMD64 ABI: DRIVE_LAYOUT_INFORMATION_EX
// has a 48-byte header and 144-byte PARTITION_INFORMATION_EX entries.
// https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-drive_layout_information_ex
// https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-partition_information_ex
const (
	ioctlDiskGetDriveLayoutEx = 0x00070050
	adDiskLayoutHeaderBytes = 48
	adDiskPartitionEntryBytes = 144
	adDiskPartitionLimit = 1024
	adPartitionMBR = 0
	adPartitionGPT = 1
	adPartitionRAW = 2
	adZeroGUID = "00000000-0000-0000-0000-000000000000"
)

// ADCriticalDiskLayout retains partition-table metadata observed on one
// already-correlated critical disk. It is not an image or restore recipe.
type ADCriticalDiskLayout struct {
	DiskNumber           uint32                    `json:"disk_number"`
	Style                string                    `json:"style"`
	MBRSignature         *uint32                   `json:"mbr_signature,omitempty"`
	GPTDiskID            string                    `json:"gpt_disk_id,omitempty"`
	NativePartitionCount uint32                    `json:"native_partition_count"`
	Partitions           []ADCriticalDiskPartition `json:"partitions"`
}

// ADCriticalDiskPartition preserves the native extent and relevant MBR or
// GPT identity. The MBR boot indicator is a flag, not a bootability claim.
type ADCriticalDiskPartition struct {
	PartitionNumber  uint32  `json:"partition_number"`
	StartingOffset   uint64  `json:"starting_offset"`
	LengthBytes      uint64  `json:"length_bytes"`
	EntryState       string  `json:"entry_state"`
	MBRType          *uint8  `json:"mbr_type,omitempty"`
	MBRBootIndicator *bool   `json:"mbr_boot_indicator,omitempty"`
	MBRRecognized    *bool   `json:"mbr_recognized,omitempty"`
	GPTPartitionType string  `json:"gpt_partition_type,omitempty"`
	GPTPartitionID   string  `json:"gpt_partition_id,omitempty"`
	GPTAttributes    *uint64 `json:"gpt_attributes,omitempty"`
}

// readADCriticalDiskLayout opens only the already-observed disk number with
// read access and issues the fixed GET_DRIVE_LAYOUT_EX metadata request.
// No ReadFile, write access, partition changes, locks or dismounts occur.
// https://learn.microsoft.com/windows/win32/api/winioctl/ni-winioctl-ioctl_disk_get_drive_layout_ex
func readADCriticalDiskLayout(disk uint32) (ADCriticalDiskLayout, error) {
	if runtime.GOARCH != "amd64" {
		return ADCriticalDiskLayout{}, fmt.Errorf("unsupported disk layout ABI")
	}
	path, err := syscall.UTF16PtrFromString(fmt.Sprintf(`\\.\PhysicalDrive%d`, disk))
	if err != nil {
		return ADCriticalDiskLayout{}, err
	}
	h, err := syscall.CreateFile(path, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING, 0, 0)
	runtime.KeepAlive(path)
	if err != nil {
		return ADCriticalDiskLayout{}, fmt.Errorf("open critical disk layout metadata: %w", err)
	}
	defer syscall.CloseHandle(h)
	// A fixed bounded buffer covers ordinary MBR and GPT layouts. A driver
	// demanding more space is a review failure, not a partial success.
	buf := make([]byte, adDiskLayoutHeaderBytes+adDiskPartitionLimit*adDiskPartitionEntryBytes)
	var returned uint32
	if err := syscall.DeviceIoControl(h, ioctlDiskGetDriveLayoutEx, nil, 0,
		&buf[0], uint32(len(buf)), &returned, nil); err != nil {
		return ADCriticalDiskLayout{}, fmt.Errorf("read critical disk layout metadata: %w", err)
	}
	return decodeADCriticalDiskLayout(disk, buf, returned)
}

func decodeADCriticalDiskLayout(disk uint32, buf []byte, returned uint32) (ADCriticalDiskLayout, error) {
	var out ADCriticalDiskLayout
	if returned < adDiskLayoutHeaderBytes || uint64(returned) > uint64(len(buf)) ||
		returned > adDiskLayoutHeaderBytes+adDiskPartitionLimit*adDiskPartitionEntryBytes {
		return out, fmt.Errorf("invalid disk layout returned length")
	}
	b := buf[:returned]
	style := binary.LittleEndian.Uint32(b[:4])
	count := binary.LittleEndian.Uint32(b[4:8])
	if count > adDiskPartitionLimit || uint64(adDiskLayoutHeaderBytes)+uint64(count)*adDiskPartitionEntryBytes > uint64(returned) {
		return out, fmt.Errorf("invalid disk layout partition count")
	}
	out = ADCriticalDiskLayout{DiskNumber: disk, NativePartitionCount: count, Partitions: []ADCriticalDiskPartition{}}
	switch style {
	case adPartitionMBR:
		out.Style = "mbr"
		sig := binary.LittleEndian.Uint32(b[8:12])
		out.MBRSignature = &sig
	case adPartitionGPT:
		out.Style = "gpt"
		out.GPTDiskID = adDiskGUID(b[8:24])
		if out.GPTDiskID == adZeroGUID {
			return ADCriticalDiskLayout{}, fmt.Errorf("zero GPT disk identity")
		}
		usableStart := binary.LittleEndian.Uint64(b[24:32])
		usableLength := binary.LittleEndian.Uint64(b[32:40])
		maxPartitions := binary.LittleEndian.Uint32(b[40:44])
		if !validADPartitionRange(usableStart, usableLength) || maxPartitions == 0 || count > maxPartitions {
			return ADCriticalDiskLayout{}, fmt.Errorf("invalid GPT usable range or partition capacity")
		}
	case adPartitionRAW:
		if count != 0 {
			return ADCriticalDiskLayout{}, fmt.Errorf("raw disk reports partition entries")
		}
		out.Style = "raw"
		return out, nil
	default:
		return ADCriticalDiskLayout{}, fmt.Errorf("unsupported disk partition style %d", style)
	}
	numbers := map[uint32]bool{}
	gptIDs := map[string]bool{}
	for i := uint32(0); i < count; i++ {
		at := adDiskLayoutHeaderBytes + int(i)*adDiskPartitionEntryBytes
		p := b[at:at+adDiskPartitionEntryBytes]
		entryStyle := binary.LittleEndian.Uint32(p[:4])
		start := binary.LittleEndian.Uint64(p[8:16])
		length := binary.LittleEndian.Uint64(p[16:24])
		number := binary.LittleEndian.Uint32(p[24:28])
		// MBR layouts may include unused table slots. Retain the native
		// count but do not turn empty slots into partition identities.
		if style == adPartitionMBR && entryStyle == adPartitionMBR &&
			p[32] == 0 && length == 0 && number == 0 {
			continue
		}
		if style == adPartitionGPT && (entryStyle == adPartitionGPT || entryStyle == adPartitionRAW) &&
			adDiskGUID(p[32:48]) == adZeroGUID && length == 0 && number == 0 {
			continue
		}
		if entryStyle != style || !validADPartitionRange(start, length) {
			return ADCriticalDiskLayout{}, fmt.Errorf("invalid disk partition entry %d", i)
		}
		entry := ADCriticalDiskPartition{PartitionNumber: number, StartingOffset: start,
			LengthBytes: length, EntryState: "partition_observed"}
		switch style {
		case adPartitionMBR:
			typ := p[32]
			if typ == 0 || p[33] > 1 || p[34] > 1 {
				return ADCriticalDiskLayout{}, fmt.Errorf("invalid MBR partition type or flag")
			}
			boot, recognized := p[33] == 1, p[34] == 1
			entry.MBRType, entry.MBRBootIndicator, entry.MBRRecognized = &typ, &boot, &recognized
			switch typ {
			case 0x05, 0x0f, 0x85:
				// Extended containers can overlap their logical partitions.
				// They are not independent volume partition identities.
				entry.EntryState = "extended_container_observed"
			case 0x42:
				entry.EntryState = "partition_type_requires_review"
			default:
				if !recognized {
					entry.EntryState = "partition_type_requires_review"
				}
			}
		case adPartitionGPT:
			entry.GPTPartitionType = adDiskGUID(p[32:48])
			entry.GPTPartitionID = adDiskGUID(p[48:64])
			if entry.GPTPartitionType == adZeroGUID || entry.GPTPartitionID == adZeroGUID ||
				gptIDs[entry.GPTPartitionID] {
				return ADCriticalDiskLayout{}, fmt.Errorf("invalid or duplicate GPT partition identity")
			}
			gptIDs[entry.GPTPartitionID] = true
			attrs := binary.LittleEndian.Uint64(p[64:72])
			entry.GPTAttributes = &attrs
			usableStart := binary.LittleEndian.Uint64(b[24:32])
			usableLength := binary.LittleEndian.Uint64(b[32:40])
			if start < usableStart || start+length > usableStart+usableLength {
				return ADCriticalDiskLayout{}, fmt.Errorf("GPT partition outside usable range")
			}
			switch entry.GPTPartitionType {
			case "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", // Basic data
				"c12a7328-f81f-11d2-ba4b-00a0c93ec93b", // EFI system
				"de94bba4-06d1-4d40-a16a-bfd50179d6ac": // Windows recovery
			default:
				entry.EntryState = "partition_type_requires_review"
			}
		}
		if entry.EntryState != "extended_container_observed" {
			if number == 0 {
				entry.EntryState = "partition_number_unavailable"
			} else if numbers[number] {
				return ADCriticalDiskLayout{}, fmt.Errorf("duplicate disk partition number")
			} else {
				numbers[number] = true
			}
		}
		out.Partitions = append(out.Partitions, entry)
	}
	return out, nil
}

// Native LARGE_INTEGER values are signed; reject zero length, negative
// values encoded as unsigned, and overflowing endpoints before matching.
func validADPartitionRange(start, length uint64) bool {
	return length != 0 && length <= 1<<63-1 && start <= 1<<63-1-length
}

// adDiskGUID converts a Windows GUID's little-endian numeric fields.
// Callers supply a validated 16-byte slice of the native layout buffer.
func adDiskGUID(b []byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(b[:4]),
		binary.LittleEndian.Uint16(b[4:6]), binary.LittleEndian.Uint16(b[6:8]), b[8:10], b[10:16])
}

// correlateADCriticalPartition requires an exact, unique non-container
// partition range on the same observed disk. A similar size, partially
// overlapping extent, or unsupported partition entry is not a match.
func correlateADCriticalPartition(extent ADCriticalVolumeExtent, layout ADCriticalDiskLayout) (*ADCriticalDiskPartition, string) {
	if extent.DiskNumber != layout.DiskNumber || !validADPartitionRange(extent.StartingOffset, extent.LengthBytes) {
		return nil, "disk_or_extent_identity_mismatch"
	}
	if layout.Style != "mbr" && layout.Style != "gpt" {
		return nil, "partition_layout_requires_review"
	}
	var matched *ADCriticalDiskPartition
	overlaps := 0
	end := extent.StartingOffset + extent.LengthBytes
	for _, p := range layout.Partitions {
		if p.EntryState == "extended_container_observed" {
			continue
		}
		if !validADPartitionRange(p.StartingOffset, p.LengthBytes) {
			return nil, "invalid_partition_extent"
		}
		if extent.StartingOffset < p.StartingOffset+p.LengthBytes && p.StartingOffset < end {
			overlaps++
			if p.StartingOffset == extent.StartingOffset && p.LengthBytes == extent.LengthBytes {
				copy := p
				matched = &copy
			}
		}
	}
	if overlaps != 1 || matched == nil {
		return nil, "partition_extent_match_unestablished"
	}
	if matched.EntryState != "partition_observed" || matched.PartitionNumber == 0 {
		return matched, "partition_identity_requires_review"
	}
	return matched, "partition_extent_identity_matched"
}
