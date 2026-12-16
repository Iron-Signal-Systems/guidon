// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const ioctlVolumeDiskExtents=0x00560000

var kernel=syscall.NewLazyDLL("kernel32.dll")

func nativeString(buf []uint16) (string,error) {
	for i,c:=range buf {
		if c==0 {
			if i==0 {return "",fmt.Errorf("empty native string")}
			return syscall.UTF16ToString(buf[:i]),nil
		}
	}
	return "",fmt.Errorf("unterminated native string")
}

func pathVolume(path string) (string,error) {
	if !filepath.IsAbs(path) || strings.HasPrefix(path,`\\`) {return "",fmt.Errorf("unsupported source path %q",path)}
	if _,err:=os.Stat(path);err!=nil {return "",fmt.Errorf("source path %s: %w",path,err)}
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil {return "",err}
	buf:=make([]uint16,32768)
	proc:=kernel.NewProc("GetVolumePathNameW")
	if err:=proc.Find();err!=nil {return "",err}
	rc,_,e:=proc.Call(uintptr(unsafe.Pointer(p)),uintptr(unsafe.Pointer(&buf[0])),uintptr(len(buf)))
	runtime.KeepAlive(p)
	runtime.KeepAlive(buf)
	if rc==0 {return "",fmt.Errorf("GetVolumePathNameW: %w",e)}
	return nativeString(buf)
}

func volumeGUID(root string) (string,error) {
	p,err:=syscall.UTF16PtrFromString(root)
	if err!=nil {return "",err}
	buf:=make([]uint16,128)
	proc:=kernel.NewProc("GetVolumeNameForVolumeMountPointW")
	if err:=proc.Find();err!=nil {return "",err}
	rc,_,e:=proc.Call(uintptr(unsafe.Pointer(p)),uintptr(unsafe.Pointer(&buf[0])),uintptr(len(buf)))
	runtime.KeepAlive(p)
	runtime.KeepAlive(buf)
	if rc==0 {return "",fmt.Errorf("GetVolumeNameForVolumeMountPointW: %w",e)}
	s,err:=nativeString(buf)
	if err!=nil {return "",err}
	if len(s)!=49 || !strings.HasPrefix(strings.ToLower(s),`\\?\volume{`) || !strings.HasSuffix(s,`}\`) {
		return "",fmt.Errorf("unexpected volume GUID path")
	}
	return s,nil
}

// ADCriticalVolumeExtent retains the geometry validated by the existing
// single-disk policy. These are metadata offsets, not raw-read instructions.
type ADCriticalVolumeExtent struct {
	DiskNumber     uint32 `json:"disk_number"`
	StartingOffset uint64 `json:"starting_offset"`
	LengthBytes    uint64 `json:"length_bytes"`
}

func singleDisk(guid string) (uint32,error) {
	extent,err:=readSingleDiskExtent(guid)
	return extent.DiskNumber,err
}

// readSingleDiskExtent uses the same metadata-only volume handle and IOCTL
// as singleDisk. No disk or volume data is read, locked or dismounted.
func readSingleDiskExtent(guid string) (ADCriticalVolumeExtent,error) {
	var extent ADCriticalVolumeExtent
	p,err:=syscall.UTF16PtrFromString(strings.TrimSuffix(guid,`\`))
	if err!=nil {return extent,err}
	h,err:=syscall.CreateFile(p,0,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,0,0)
	if err!=nil {return extent,fmt.Errorf("open volume: %w",err)}
	defer syscall.CloseHandle(h)
	var buf [32]byte
	var n uint32
	if err:=syscall.DeviceIoControl(h,ioctlVolumeDiskExtents,nil,0,&buf[0],uint32(len(buf)),&n,nil);err!=nil {
		return extent,fmt.Errorf("volume disk extents: %w",err)
	}
	return decodeSingleDiskExtent(buf[:],n)
}

func decodeExtent(b []byte,n uint32) (uint32,error) {
	extent,err:=decodeSingleDiskExtent(b,n)
	return extent.DiskNumber,err
}

func decodeSingleDiskExtent(b []byte,n uint32) (ADCriticalVolumeExtent,error) {
	var extent ADCriticalVolumeExtent
	// VOLUME_DISK_EXTENTS on Windows AMD64 has 8-byte aligned DISK_EXTENT.
	if n!=32 || len(b)<int(n) || binary.LittleEndian.Uint32(b[:4])!=1 {
		return extent,fmt.Errorf("unsupported or malformed volume disk extents")
	}
	start:=binary.LittleEndian.Uint64(b[16:24])
	length:=binary.LittleEndian.Uint64(b[24:32])
	if length==0 || length>1<<63-1 || start>1<<63-1-length {return extent,fmt.Errorf("invalid disk extent")}
	return ADCriticalVolumeExtent{DiskNumber:binary.LittleEndian.Uint32(b[8:12]),StartingOffset:start,LengthBytes:length},nil
}

func inspectVolume(root string) (Target,error) {
	var t Target
	p,err:=syscall.UTF16PtrFromString(root)
	if err!=nil {return t,err}
	drive:=kernel.NewProc("GetDriveTypeW")
	info:=kernel.NewProc("GetVolumeInformationW")
	space:=kernel.NewProc("GetDiskFreeSpaceExW")
	for _,proc:=range []*syscall.LazyProc{drive,info,space} {
		if err:=proc.Find();err!=nil {return t,err}
	}
	rc,_,_:=drive.Call(uintptr(unsafe.Pointer(p)))
	if rc!=3 {return t,fmt.Errorf("volume %s is not fixed local storage (type %d)",root,rc)}
	fs:=make([]uint16,64)
	rc,_,e:=info.Call(uintptr(unsafe.Pointer(p)),0,0,0,0,0,uintptr(unsafe.Pointer(&fs[0])),uintptr(len(fs)))
	runtime.KeepAlive(fs)
	if rc==0 {return t,fmt.Errorf("GetVolumeInformationW: %w",e)}
	t.FileSystem,err=nativeString(fs)
	if err!=nil {return t,err}
	if !strings.EqualFold(t.FileSystem,"NTFS") {return t,fmt.Errorf("unsupported filesystem %s",t.FileSystem)}
	rc,_,e=space.Call(uintptr(unsafe.Pointer(p)),uintptr(unsafe.Pointer(&t.AvailableBytes)),uintptr(unsafe.Pointer(&t.CapacityBytes)),uintptr(unsafe.Pointer(&t.FreeBytes)))
	runtime.KeepAlive(p)
	runtime.KeepAlive(&t)
	if rc==0 {return t,fmt.Errorf("GetDiskFreeSpaceExW: %w",e)}
	t.Drive=root
	if strings.HasPrefix(root,`\\`) {
		t.VolumeGUID,err=guidRoot(root)
		if err!=nil || len(root)!=49 {return t,fmt.Errorf("invalid resolved volume root")}
	} else {
		t.VolumeGUID,err=volumeGUID(root)
		if err!=nil {return t,err}
	}
	t.DiskNumber,err=singleDisk(t.VolumeGUID)
	if err!=nil {return t,err}
	return t,nil
}

func requireFresh(root string) error {
	entries,err:=os.ReadDir(root)
	if err!=nil {return fmt.Errorf("destination root: %w",err)}
	for _,e:=range entries {
		// Windows creates these protected directories on a new NTFS volume.
		// Reject everything else, including any existing native backup.
		if (strings.EqualFold(e.Name(),"System Volume Information") || strings.EqualFold(e.Name(),"$RECYCLE.BIN")) && e.IsDir() && e.Type()&os.ModeSymlink==0 {
			continue
		}
		return fmt.Errorf("destination is not fresh: existing root entry %q",e.Name())
	}
	return nil
}

func windowsDirectory() (string,error) {
	buf:=make([]uint16,32768)
	proc:=kernel.NewProc("GetWindowsDirectoryW")
	if err:=proc.Find();err!=nil {return "",err}
	n,_,e:=proc.Call(uintptr(unsafe.Pointer(&buf[0])),uintptr(len(buf)))
	runtime.KeepAlive(buf)
	if n==0 {return "",fmt.Errorf("GetWindowsDirectoryW: %w",e)}
	if n>=uintptr(len(buf)) || buf[n]!=0 {return "",fmt.Errorf("invalid Windows directory")}
	return nativeString(buf)
}
