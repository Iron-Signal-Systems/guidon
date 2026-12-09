// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	layoutHeaderBytes=48
	partitionEntryBytes=144
	maxPartitions=256
	basicDataGUID="ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
	reservedGUID="e3c9e316-0b5c-4db8-817d-f92df00215ae"
	efiGUID="c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
)

type DiskLayout struct {
	DiskNumber uint32 `json:"disk_number"`
	Style string `json:"partition_style"`
	DiskID string `json:"disk_id"`
	Partitions []Partition `json:"partitions"`
}

type Partition struct {
	Number uint32 `json:"number"`
	Offset uint64 `json:"offset_bytes"`
	Length uint64 `json:"length_bytes"`
	Kind string `json:"kind"`
	TypeID string `json:"type_id"`
	PartitionID string `json:"partition_id,omitempty"`
	Attributes uint64 `json:"gpt_attributes,omitempty"`
	Active bool `json:"mbr_active"`
}

// Native GUIDs use little-endian first three fields.
func layoutGUID(b []byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x",binary.LittleEndian.Uint32(b[:4]),binary.LittleEndian.Uint16(b[4:6]),binary.LittleEndian.Uint16(b[6:8]),b[8:10],b[10:16])
}

// decodeLayout implements the AMD64 DRIVE_LAYOUT_INFORMATION_EX ABI.
// It reports partition types, not an authoritative WSB critical volume list.
func decodeLayout(disk uint32,b []byte) (DiskLayout,error) {
	l:=DiskLayout{DiskNumber:disk,Partitions:[]Partition{}}
	if len(b)<layoutHeaderBytes {return l,fmt.Errorf("short drive layout header")}
	style:=binary.LittleEndian.Uint32(b[:4])
	count:=binary.LittleEndian.Uint32(b[4:8])
	if count==0 || count>maxPartitions || len(b)<layoutHeaderBytes+int(count)*partitionEntryBytes {
		return l,fmt.Errorf("invalid drive layout partition count %d",count)
	}
	switch style {
	case 0:
		l.Style="MBR"
		l.DiskID=fmt.Sprintf("%08x",binary.LittleEndian.Uint32(b[8:12]))
	case 1:
		l.Style="GPT"
		l.DiskID=layoutGUID(b[8:24])
	default:
		return l,fmt.Errorf("unsupported drive partition style %d",style)
	}
	seen:=map[uint32]bool{}
	for i:=uint32(0);i<count;i++ {
		pos:=layoutHeaderBytes+int(i)*partitionEntryBytes
		p:=b[pos:pos+partitionEntryBytes]
		s:=binary.LittleEndian.Uint32(p[:4])
		offset:=binary.LittleEndian.Uint64(p[8:16])
		length:=binary.LittleEndian.Uint64(p[16:24])
		number:=binary.LittleEndian.Uint32(p[24:28])
		// MBR layouts may contain unused zero-length entries.
		if style==0 && length==0 && p[32]==0 {continue}
		if s!=style || number==0 || seen[number] || length==0 || length>1<<63-1 || offset>1<<63-1-length {
			return l,fmt.Errorf("invalid partition entry %d",i)
		}
		seen[number]=true
		x:=Partition{Number:number,Offset:offset,Length:length}
		if style==0 {
			if p[33]>1 {return l,fmt.Errorf("invalid MBR boot flag")}
			x.TypeID=fmt.Sprintf("%02x",p[32])
			x.Active=p[33]!=0
			x.Kind="mbr_partition"
			if x.Active {x.Kind="mbr_active_partition"}
		} else {
			x.TypeID=layoutGUID(p[32:48])
			x.PartitionID=layoutGUID(p[48:64])
			x.Attributes=binary.LittleEndian.Uint64(p[64:72])
			switch x.TypeID {
			case basicDataGUID: x.Kind="basic_data"
			case reservedGUID: x.Kind="microsoft_reserved"
			case efiGUID: x.Kind="efi_system"
			default: x.Kind="other_gpt_partition"
			}
		}
		l.Partitions=append(l.Partitions,x)
	}
	if len(l.Partitions)==0 {return l,fmt.Errorf("no allocated partitions")}
	return l,nil
}

// validateDestinationLayout deliberately supports only a dedicated GPT
// data disk with exactly one data partition and an optional MSR.
func validateDestinationLayout(l DiskLayout,offset,length uint64) error {
	if l.Style!="GPT" || !uuid(l.DiskID,false) || strings.ReplaceAll(l.DiskID,"-","")==strings.Repeat("0",32) {
		return fmt.Errorf("destination requires a valid GPT disk identity")
	}
	data,reserved:=0,0
	for i,p:=range l.Partitions {
		if p.Length==0 || p.Length>1<<63-1 || p.Offset>1<<63-1-p.Length {return fmt.Errorf("invalid destination extent")}
		for _,q:=range l.Partitions[:i] {
			if p.Offset<q.Offset+q.Length && q.Offset<p.Offset+p.Length {return fmt.Errorf("overlapping destination partitions")}
		}
		switch p.TypeID {
		case basicDataGUID:
			data++
			if p.Offset!=offset || p.Length!=length || p.Attributes!=0 {
				return fmt.Errorf("destination data partition does not match volume extent or has unsupported attributes")
			}
		case reservedGUID:
			reserved++
			if p.Attributes!=0 {return fmt.Errorf("unexpected reserved partition attributes")}
		default:
			return fmt.Errorf("destination disk contains non-data partition %s",p.TypeID)
		}
		if !uuid(p.PartitionID,false) || strings.ReplaceAll(p.PartitionID,"-","")==strings.Repeat("0",32) {return fmt.Errorf("invalid GPT partition identity")}
	}
	if data!=1 || reserved>1 {return fmt.Errorf("destination requires exactly one basic data partition and at most one MSR")}
	return nil
}
