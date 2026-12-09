// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

const ioctlDiskGetDriveLayoutEx=0x00070050

func inspectDiskLayout(disk uint32) (DiskLayout,error) {
	var l DiskLayout
	path,err:=syscall.UTF16PtrFromString(fmt.Sprintf(`\\.\PhysicalDrive%d`,disk))
	if err!=nil {return l,err}
	handle,err:=syscall.CreateFile(path,0,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,0,0)
	if err!=nil {return l,fmt.Errorf("open physical disk %d: %w",disk,err)}
	defer syscall.CloseHandle(handle)
	buf:=make([]byte,layoutHeaderBytes+maxPartitions*partitionEntryBytes)
	var n uint32
	if err:=syscall.DeviceIoControl(handle,ioctlDiskGetDriveLayoutEx,nil,0,&buf[0],uint32(len(buf)),&n,nil);err!=nil {
		return l,fmt.Errorf("disk %d layout: %w",disk,err)
	}
	if n>uint32(len(buf)) {return l,fmt.Errorf("oversized disk layout")}
	return decodeLayout(disk,buf[:n])
}

func destinationExtent(guid string) (uint32,uint64,uint64,error) {
	if len(guid)!=49 {return 0,0,0,fmt.Errorf("invalid volume GUID path")}
	path,err:=syscall.UTF16PtrFromString(guid[:len(guid)-1])
	if err!=nil {return 0,0,0,err}
	handle,err:=syscall.CreateFile(path,0,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,0,0)
	if err!=nil {return 0,0,0,fmt.Errorf("open destination volume extent: %w",err)}
	defer syscall.CloseHandle(handle)
	var buf [32]byte
	var n uint32
	if err:=syscall.DeviceIoControl(handle,ioctlVolumeDiskExtents,nil,0,&buf[0],uint32(len(buf)),&n,nil);err!=nil {return 0,0,0,fmt.Errorf("query destination volume extent: %w",err)}
	disk,err:=decodeExtent(buf[:],n)
	if err!=nil {return 0,0,0,err}
	return disk,binary.LittleEndian.Uint64(buf[16:24]),binary.LittleEndian.Uint64(buf[24:32]),nil
}

func inspectCaptureLayouts(target Target,sources []Target) (DiskLayout,[]DiskLayout,error) {
	var empty DiskLayout
	disk,offset,length,err:=destinationExtent(target.VolumeGUID)
	if err!=nil {return empty,nil,err}
	if disk!=target.DiskNumber {return empty,nil,fmt.Errorf("destination disk mapping changed")}
	l,err:=inspectDiskLayout(disk)
	if err!=nil {return empty,nil,err}
	if err:=validateDestinationLayout(l,offset,length);err!=nil {return empty,nil,err}
	layouts:=[]DiskLayout{}
	seen:=map[uint32]bool{}
	for _,s:=range sources {
		if seen[s.DiskNumber] {continue}
		v,err:=inspectDiskLayout(s.DiskNumber)
		if err!=nil {return empty,nil,err}
		layouts=append(layouts,v)
		seen[s.DiskNumber]=true
	}
	return l,layouts,nil
}
