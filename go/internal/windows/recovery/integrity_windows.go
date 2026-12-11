// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"
)

const maxIntegrityEntries = 100000

// IntegrityEntry identifies one ordinary directory or file in the native
// backup tree. The digest covers only the unnamed file data stream.
type IntegrityEntry struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	Size int64 `json:"size_bytes"`
	SHA256 string `json:"sha256,omitempty"`
}

// IntegrityBaseline is a read-only observed content baseline, not a
// signature, immutable custody receipt or restore certification.
type IntegrityBaseline struct {
	Schema string `json:"schema"`
	OperationID string `json:"operation_id"`
	DestinationGUID string `json:"destination_volume_guid"`
	DestinationDiskID string `json:"destination_disk_id"`
	Catalog CatalogSet `json:"catalog"`
	StartedUTC time.Time `json:"started_utc"`
	FinishedUTC time.Time `json:"finished_utc"`
	Entries []IntegrityEntry `json:"entries"`
	FileCount int `json:"file_count"`
	TotalBytes uint64 `json:"total_bytes"`
	State string `json:"state"`
}

type integrityIdentity struct {
	Entry IntegrityEntry
	Info syscall.ByHandleFileInformation
}

func inspectIntegrityObject(path,relative string,hash bool) (out integrityIdentity,err error) {
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil {return out,err}
	// No write or delete sharing. Open the object itself, not a reparse
	// target. No backup privilege escalation or file-content writes.
	const readAttributes=0x80
	const openReparsePoint=0x00200000
	attr,err:=syscall.GetFileAttributes(p)
	if err!=nil {return out,err}
	if attr&syscall.FILE_ATTRIBUTE_REPARSE_POINT!=0 {return out,fmt.Errorf("reparse point refused")}
	access:=uint32(readAttributes)
	if hash && attr&syscall.FILE_ATTRIBUTE_DIRECTORY==0 {access=syscall.GENERIC_READ}
	h,err:=syscall.CreateFile(p,access,syscall.FILE_SHARE_READ,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|openReparsePoint,0)
	if err!=nil {return out,err}
	f:=os.NewFile(uintptr(h),path)
	defer func(){if e:=f.Close();err==nil && e!=nil {err=e}}()
	if err:=syscall.GetFileInformationByHandle(h,&out.Info);err!=nil {return out,err}
	if out.Info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT!=0 {return out,fmt.Errorf("opened reparse point refused")}
	if (attr^out.Info.FileAttributes)&syscall.FILE_ATTRIBUTE_DIRECTORY!=0 {return out,fmt.Errorf("object type changed")}
	out.Entry=IntegrityEntry{Path:relative,Kind:"directory"}
	if out.Info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY!=0 {return out,nil}
	size:=uint64(out.Info.FileSizeHigh)<<32|uint64(out.Info.FileSizeLow)
	if size>1<<63-1 {return out,fmt.Errorf("unsupported file size")}
	out.Entry.Kind="file"
	out.Entry.Size=int64(size)
	if hash {
		d:=sha256.New()
		n,e:=io.CopyBuffer(d, f,make([]byte,1<<20))
		if e!=nil {return out,e}
		if n!=out.Entry.Size {return out,fmt.Errorf("file size changed while hashing")}
		out.Entry.SHA256="sha256:"+hex.EncodeToString(d.Sum(nil))
		var after syscall.ByHandleFileInformation
		if err:=syscall.GetFileInformationByHandle(h,&after);err!=nil {return out,err}
		if !stableIntegrityIdentity(out.Info,after) {return out,fmt.Errorf("file identity or metadata changed while hashing")}
	}
	return out,nil
}

func stableIntegrityIdentity(a,b syscall.ByHandleFileInformation) bool {
	// Access time can change because of our own read. Other recorded fields
	// must remain stable, including identity, link count, attributes and size.
	a.LastAccessTime=syscall.Filetime{}
	b.LastAccessTime=syscall.Filetime{}
	return a==b
}

func scanIntegrityTree(root string,hash bool) ([]integrityIdentity,error) {
	var entries []integrityIdentity
	var visit func(string,string,int) error
	visit=func(path,relative string,depth int) error {
		if depth>64 || len(entries)>=maxIntegrityEntries {return fmt.Errorf("backup inventory exceeds limits")}
		o,err:=inspectIntegrityObject(path,relative,hash)
		if err!=nil {return fmt.Errorf("inspect %s: %w",relative,err)}
		entries=append(entries,o)
		if o.Entry.Kind!="directory" {return nil}
		children,err:=os.ReadDir(path)
		if err!=nil {return err}
		for _,child:=range children {
			if err:=visit(filepath.Join(path,child.Name()),filepath.ToSlash(filepath.Join(relative,child.Name())),depth+1);err!=nil {return err}
		}
		return nil
	}
	if err:=visit(root,".",0);err!=nil {return nil,err}
	return entries,nil
}

func sameIntegrityInventory(a,b []integrityIdentity) bool {
	if len(a)!=len(b) {return false}
	for i:=range a {
		x,y:=a[i].Entry,b[i].Entry
		x.SHA256="";y.SHA256=""
		if x!=y || !stableIntegrityIdentity(a[i].Info,b[i].Info) {return false}
	}
	return true
}

// ObserveIntegrityBaseline reads the entire ordinary WindowsImageBackup
// tree under a quiescent, administrator-controlled local destination.
// A second metadata inventory and catalog read detect ordinary concurrent
// changes. They are not a snapshot or proof against a malicious writer.
func ObserveIntegrityBaseline(drive,volume,diskID,operation,setID,snapshotID string) (IntegrityBaseline,error) {
	var b IntegrityBaseline
	if !uuid(operation,true) || !uuid(diskID,false) || !uuid(setID,false) || !uuid(snapshotID,false) {return b,fmt.Errorf("exact operation, disk, set and snapshot IDs required")}
	root,err:=driveRoot(drive)
	if err!=nil {return b,err}
	want,err:=guidRoot(volume)
	if err!=nil || ValidateVolumeRoot(volume)!=nil {return b,fmt.Errorf("exact destination volume GUID required")}
	identity:=func() error {
		g,err:=volumeGUID(root)
		if err!=nil {return err}
		if !strings.EqualFold(g,want) {return fmt.Errorf("destination volume changed")}
		n,err:=singleDisk(g)
		if err!=nil {return err}
		layout,err:=inspectDiskLayout(n)
		if err!=nil {return err}
		if layout.DiskID!=diskID {return fmt.Errorf("destination disk changed")}
		o,err:=InspectBackupOwnership()
		if err!=nil {return err}
		if o.State!="no_active_job_or_policy_observed" {return fmt.Errorf("backup ownership not idle: %s",o.State)}
		return nil
	}
	if err:=identity();err!=nil {return b,err}
	before,err:=InspectLocalCatalog(drive,volume)
	if err!=nil {return b,err}
	if len(before.Sets)!=1 || before.Sets[0].BackupSetID!=setID || before.Sets[0].SnapshotID!=snapshotID {return b,fmt.Errorf("catalog does not match requested single recovery set")}
	b=IntegrityBaseline{Schema:"guidon.local_integrity_baseline.v1",OperationID:operation,DestinationGUID:want,DestinationDiskID:diskID,Catalog:before.Sets[0],StartedUTC:time.Now().UTC()}
	path:=filepath.Join(root,"WindowsImageBackup")
	a,err:=scanIntegrityTree(path,true)
	if err!=nil {return IntegrityBaseline{},err}
	if len(a)==0 || a[0].Entry.Kind!="directory" {return IntegrityBaseline{},fmt.Errorf("native backup directory missing")}
	second,err:=scanIntegrityTree(path,false)
	if err!=nil {return IntegrityBaseline{},err}
	if !sameIntegrityInventory(a,second) {return IntegrityBaseline{},fmt.Errorf("backup inventory changed during baseline")}
	after,err:=InspectLocalCatalog(drive,volume)
	if err!=nil {return IntegrityBaseline{},err}
	if before.Machine!=after.Machine || !reflect.DeepEqual(before.Sets,after.Sets) {return IntegrityBaseline{},fmt.Errorf("native catalog changed during baseline")}
	if err:=identity();err!=nil {return IntegrityBaseline{},err}
	for _,o:=range a {
		b.Entries=append(b.Entries,o.Entry)
		if o.Entry.Kind=="file" {
			n:=uint64(o.Entry.Size)
			if n>^uint64(0)-b.TotalBytes {return IntegrityBaseline{},fmt.Errorf("byte count overflow")}
			b.TotalBytes+=n
			b.FileCount++
		}
	}
	if b.FileCount==0 || b.TotalBytes==0 {return IntegrityBaseline{},fmt.Errorf("empty backup tree")}
	b.FinishedUTC=time.Now().UTC()
	b.State="file_content_baseline_observed_custody_unverified"
	return b,nil
}
