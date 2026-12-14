// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	vssGetSnapshotProperties=42
	vssObjectSnapshot=3
	vssObjectNotFound=0x80042308
	vssSnapshotCreated=12
)

type adWriterStatus struct {
	Instance,Writer syscall.GUID
	Name string
	State,Failure uint32
}

// Require the same selected writer instances, not just class names. The
// accepted states are deliberately phase-specific. No failed or unknown
// writer status is treated as evidence of a consistent snapshot.
func validateADWriterStatus(components []adVSSExplicitComponent,rows []adWriterStatus,phase string)error{
	needed:=map[syscall.GUID]syscall.GUID{}
	for _,c:=range components{needed[c.instance]=c.writer}
	if len(needed)==0{return fmt.Errorf("no selected writer instances")}
	seen:=map[syscall.GUID]bool{}
	for _,w:=range rows{
		if w.Instance==(syscall.GUID{})||w.Writer==(syscall.GUID{})||seen[w.Instance]{return fmt.Errorf("invalid or duplicate writer status")}
		seen[w.Instance]=true
		class,selected:=needed[w.Instance]
		if !selected{continue}
		if class!=w.Writer||w.Failure!=0{return fmt.Errorf("selected writer identity or HRESULT mismatch: %s state=%d failure=%#x",vssGUID(w.Writer),w.State,w.Failure)}
		switch phase{
		case "prepared":
			if w.State!=1&&w.State!=2{return fmt.Errorf("writer not prepared: %s state=%d",vssGUID(w.Writer),w.State)}
		case "snapshot_created":
			if w.State!=1&&w.State!=5{return fmt.Errorf("writer not ready after snapshot: %s state=%d",vssGUID(w.Writer),w.State)}
		case "backup_complete":
			if w.State!=1{return fmt.Errorf("writer not stable after completion: %s state=%d",vssGUID(w.Writer),w.State)}
		default:return fmt.Errorf("unknown writer status phase")
		}
	}
	for instance:=range needed{if !seen[instance]{return fmt.Errorf("selected writer status absent: %s",vssGUID(instance))}}
	return nil
}

// GatherWriterStatus must be paired with FreeWriterStatus before another
// gather. The names are BSTRs owned by the requester caller.
func (r *adCopyRequester) writerStatus(phase string)(rows []adWriterStatus,err error){
	if err=r.async(vssGatherWriterStatus,"GatherWriterStatus");err!=nil{return nil,err}
	defer func(){err=errors.Join(err,vssOK("FreeWriterStatus",r.call(vssFreeWriterStatus)))}()
	var count uint32
	hr,_,_:=syscall.SyscallN(backupSlot(r.backup,vssGetWriterStatusCount),uintptr(unsafe.Pointer(r.backup)),uintptr(unsafe.Pointer(&count)))
	if err=vssOK("GetWriterStatusCount",hr);err!=nil{return nil,err}
	if count==0||count>vssWriterLimit{return nil,fmt.Errorf("invalid writer status count %d",count)}
	rows=make([]adWriterStatus,0,count)
	for i:=uint32(0);i<count;i++{
		row,e:=r.readWriterStatus(i)
		if e!=nil{return nil,e}
		rows=append(rows,row)
	}
	return rows,validateADWriterStatus(r.components,rows,phase)
}

func (r *adCopyRequester) readWriterStatus(index uint32)(out adWriterStatus,err error){
	var name *uint16
	hr,_,_:=syscall.SyscallN(backupSlot(r.backup,vssGetWriterStatus),uintptr(unsafe.Pointer(r.backup)),uintptr(index),
		uintptr(unsafe.Pointer(&out.Instance)),uintptr(unsafe.Pointer(&out.Writer)),uintptr(unsafe.Pointer(&name)),
		uintptr(unsafe.Pointer(&out.State)),uintptr(unsafe.Pointer(&out.Failure)))
	if name!=nil{defer r.free.Call(uintptr(unsafe.Pointer(name)))}
	if err=vssOK("GetWriterStatus",hr);err!=nil{return out,err}
	if name==nil{return out,fmt.Errorf("null writer status name")}
	n,_,_:=r.length.Call(uintptr(unsafe.Pointer(name)))
	if n==0||n>4096{return out,fmt.Errorf("invalid writer status name length")}
	units:=unsafe.Slice(name,int(n))
	for _,u:=range units{if u==0{return out,fmt.Errorf("embedded NUL in writer status name")}}
	out.Name=string(utf16.Decode(units))
	return out,nil
}

// VSS_SNAPSHOT_PROP layout in Windows SDK vss.h, amd64 only.
type nativeADSnapshotProp struct {
	Snapshot,Set syscall.GUID
	Count int32
	Device,Original,Originating,Service,ExposedName,ExposedPath *uint16
	Provider syscall.GUID
	Attributes int32
	Created int64
	State uint32
}

func validateADSnapshotPropABI()error{
	var p nativeADSnapshotProp
	if unsafe.Sizeof(p)!=128||unsafe.Offsetof(p.Device)!=40||unsafe.Offsetof(p.Provider)!=88||
		unsafe.Offsetof(p.Created)!=112||unsafe.Offsetof(p.State)!=120{return fmt.Errorf("unsupported VSS_SNAPSHOT_PROP ABI")}
	return nil
}

type adSnapshotMapping struct {
	Volume,Device string
	Set,Snapshot,Provider syscall.GUID
	Count int32
	Attributes int32
	Created int64
	State uint32
}

func boundedADNativeString(p *uint16)(string,error){
	if p==nil{return "",fmt.Errorf("missing native snapshot string")}
	units:=make([]uint16,0,256)
	for i:=0;i<32768;i++{
		u:=*(*uint16)(unsafe.Add(unsafe.Pointer(p),i*2))
		if u==0{
			if len(units)==0{return "",fmt.Errorf("empty native snapshot string")}
			return string(utf16.Decode(units)),nil
		}
		units=append(units,u)
	}
	return "",fmt.Errorf("unterminated native snapshot string")
}

// This initial profile accepts the native local system shadow device form
// only. Other provider/device forms remain explicitly unsupported.
func validADShadowDevice(s string)bool{
	const prefix=`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy`
	if !strings.HasPrefix(s,prefix){return false}
	tail:=strings.TrimPrefix(s,prefix)
	if len(tail)==0||len(tail)>10{return false}
	for _,r:=range tail{if r<'0'||r>'9'{return false}}
	return true
}

func validateADSnapshotMapping(m adSnapshotMapping,set,id syscall.GUID,volume string,count int)error{
	if set==(syscall.GUID{})||id==(syscall.GUID{})||m.Set!=set||m.Snapshot!=id||
		m.Provider==(syscall.GUID{})||!strings.EqualFold(m.Volume,volume)||m.Count!=int32(count)||
		m.State!=vssSnapshotCreated||m.Created<=0||!validADShadowDevice(m.Device){
		return fmt.Errorf("VSS snapshot identity, source, device or state mismatch")
	}
	// No persistent, exposed, no-writers, imported or transportable set.
	if uint32(m.Attributes)&(0x1|0x4|0x8|0x10|0x20|0x80000|0x100000|0x200000)!=0{
		return fmt.Errorf("unexpected VSS snapshot attributes %#x",uint32(m.Attributes))
	}
	return nil
}

// snapshotProperties reads only the exact returned snapshot ID. On success
// the SDK free routine owns all string members. Not-found is distinct from
// an access/provider failure; neither is silently converted into a mapping.
func (r *adCopyRequester) snapshotProperties(id syscall.GUID)(out adSnapshotMapping,found bool,err error){
	if err:=validateADSnapshotPropABI();err!=nil{return out,false,err}
	if id==(syscall.GUID{}){return out,false,fmt.Errorf("zero snapshot ID")}
	dir,err:=systemDirectory()
	if err!=nil{return out,false,err}
	free:=syscall.NewLazyDLL(filepath.Join(dir,"vssapi.dll")).NewProc("VssFreeSnapshotPropertiesInternal")
	if err:=free.Find();err!=nil{return out,false,err}
	var p nativeADSnapshotProp
	arg:=[2]uint64{}
	*(*syscall.GUID)(unsafe.Pointer(&arg[0]))=id
	hr,_,_:=syscall.SyscallN(backupSlot(r.backup,vssGetSnapshotProperties),uintptr(unsafe.Pointer(r.backup)),uintptr(unsafe.Pointer(&arg[0])),uintptr(unsafe.Pointer(&p)))
	runtime.KeepAlive(&arg)
	if uint32(hr)==vssObjectNotFound{return out,false,nil}
	if err=vssOK("GetSnapshotProperties",hr);err!=nil{return out,false,err}
	defer func(){free.Call(uintptr(unsafe.Pointer(&p)));runtime.KeepAlive(&p)}()
	out=adSnapshotMapping{Set:p.Set,Snapshot:p.Snapshot,Provider:p.Provider,Count:p.Count,Attributes:p.Attributes,Created:p.Created,State:p.State}
	out.Volume,err=boundedADNativeString(p.Original)
	if err!=nil{return out,true,err}
	out.Device,err=boundedADNativeString(p.Device)
	return out,true,err
}

func (r *adCopyRequester) snapshotMappings()([]adSnapshotMapping,error){
	if r.stage!="snapshot_writer_status_observed"{return nil,fmt.Errorf("snapshot writer status not established")}
	volumes:=make([]string,0,len(r.snapshots))
	for v:=range r.snapshots{volumes=append(volumes,v)}
	sort.Strings(volumes)
	out:=make([]adSnapshotMapping,0,len(volumes))
	devices:=map[string]bool{}
	for _,v:=range volumes{
		id:=r.snapshots[v]
		m,found,err:=r.snapshotProperties(id)
		if err!=nil{return nil,err}
		if !found{return nil,fmt.Errorf("owned snapshot missing")}
		if err:=validateADSnapshotMapping(m,r.set,id,v,len(volumes));err!=nil{return nil,err}
		if devices[m.Device]{return nil,fmt.Errorf("duplicate snapshot device")}
		devices[m.Device]=true
		out=append(out,m)
	}
	if len(out)==0{return nil,fmt.Errorf("no snapshot mapping")}
	r.stage="snapshot_mappings_observed"
	return out,nil
}

// Cleanup never deletes by volume or all-context enumeration. Verify set,
// snapshot and original volume before deleting a known member, do not
// force deletion, and requery the exact ID afterwards. An absent object
// is only a point-in-time observation, especially after async failure.
func (r *adCopyRequester) deleteOwnedSnapshots()error{
	var result error
	for volume,id:=range r.snapshots{
		err:=r.deleteOwnedSnapshot(volume,id)
		result=errors.Join(result,err)
	}
	return result
}

func (r *adCopyRequester) deleteOwnedSnapshot(volume string,id syscall.GUID)error{
	m,found,err:=r.snapshotProperties(id)
	if err!=nil{return err}
	if !found{return nil}
	if m.Set!=r.set||m.Snapshot!=id||!strings.EqualFold(m.Volume,volume)||r.set==(syscall.GUID{}){
		return fmt.Errorf("refusing deletion of mismatched VSS snapshot")
	}
	arg:=[2]uint64{}
	*(*syscall.GUID)(unsafe.Pointer(&arg[0]))=id
	var deleted int32
	var remaining syscall.GUID
	hr,_,_:=syscall.SyscallN(backupSlot(r.backup,vssDeleteSnapshots),uintptr(unsafe.Pointer(r.backup)),uintptr(unsafe.Pointer(&arg[0])),vssObjectSnapshot,0,uintptr(unsafe.Pointer(&deleted)),uintptr(unsafe.Pointer(&remaining)))
	runtime.KeepAlive(&arg)
	if uint32(hr)!=vssObjectNotFound{
		if err:=vssOK("DeleteSnapshots",hr);err!=nil{return err}
		if deleted!=1||remaining!=(syscall.GUID{}){return fmt.Errorf("unexpected owned snapshot deletion result")}
	}
	_,found,err=r.snapshotProperties(id)
	if err!=nil{return err}
	if found{return fmt.Errorf("owned snapshot remains after deletion")}
	return nil
}

// Check exact historical snapshot IDs with a separate read-only requester.
// The caller is already on the capture coordinator's locked, initialized
// COM thread. Do not change the active requester's context or select
// components. VSS_CTX_ALL permits querying live snapshots in any context.
// Absence is a point-in-time observation, not proof of writer completion.
// https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-getsnapshotproperties
// https://learn.microsoft.com/windows/win32/api/vss/ne-vss-vss_snapshot_context
func VerifyADHistoricalSnapshotAbsence(ids []ADCopySnapshot)error{
	if len(ids)==0||len(ids)>64{return fmt.Errorf("invalid historical snapshot member count")}
	dir,err:=systemDirectory()
	if err!=nil{return err}
	create:=syscall.NewLazyDLL(filepath.Join(dir,"vssapi.dll")).NewProc("CreateVssBackupComponentsInternal")
	if err:=create.Find();err!=nil{return err}
	q:=&adCopyRequester{}
	hr,_,_:=create.Call(uintptr(unsafe.Pointer(&q.backup)))
	if err:=vssOK("Create historical query requester",hr);err!=nil{return err}
	if q.backup==nil||q.backup.vtable==nil{return fmt.Errorf("null historical query requester")}
	defer q.backup.release()
	if err:=vssOK("Initialize historical query",q.call(vssInitializeForBackup,0));err!=nil{return err}
	if err:=vssOK("Set historical query context",q.call(vssSetContext,0xffffffff));err!=nil{return err}
	for _,member:=range ids{
		id,err:=parseADNativeGUID(member.SnapshotID)
		if err!=nil{return err}
		_,found,err:=q.snapshotProperties(id)
		if err!=nil{return err}
		if found{return fmt.Errorf("historical snapshot still present")}
	}
	return nil
}
