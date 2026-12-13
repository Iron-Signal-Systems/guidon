// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"sort"
	"syscall"
	"unsafe"
)

const (
	vssMetadataSaveAsXML=12 // IVssExamineWriterMetadata, vsbackup.h
	adVSSMaxXMLUnits=8*1024*1024
	adVSSMaxXMLTotalBytes=64*1024*1024
)

// adVSSDocument preserves the exact UTF-16 code units of the returned
// BSTR in little-endian byte order, excluding the BSTR terminator.
// The recovery contract records this encoding; no XML reserialization.
type adVSSDocument struct {
	WriterID string
	InstanceID string
	UTF16LE []byte
}

func encodeADVSSXML(units []uint16)([]byte,error){
	if len(units)==0||len(units)>adVSSMaxXMLUnits{return nil,fmt.Errorf("VSS XML length outside bounds")}
	for i:=0;i<len(units);i++{
		u:=units[i]
		switch{
		case u==0:return nil,fmt.Errorf("embedded NUL in VSS XML")
		case u>=0xd800&&u<=0xdbff:
			if i+1>=len(units)||units[i+1]<0xdc00||units[i+1]>0xdfff{return nil,fmt.Errorf("invalid VSS XML surrogate")}
			i++
		case u>=0xdc00&&u<=0xdfff:return nil,fmt.Errorf("invalid VSS XML surrogate")
		}
	}
	out:=make([]byte,len(units)*2)
	for i,u:=range units{binary.LittleEndian.PutUint16(out[2*i:],u)}
	return out,nil
}

func (r *adCopyRequester) readXML(obj *vssInterface,slot uintptr)([]byte,error){
	if obj==nil||obj.vtable==nil||slot==0{return nil,fmt.Errorf("invalid VSS XML interface")}
	var xml *uint16
	hr,_,_:=syscall.SyscallN(slot,uintptr(unsafe.Pointer(obj)),uintptr(unsafe.Pointer(&xml)))
	if xml!=nil{defer r.free.Call(uintptr(unsafe.Pointer(xml)))}
	if err:=vssOK("SaveAsXML",hr);err!=nil{return nil,err}
	if xml==nil{return nil,fmt.Errorf("VSS returned null XML")}
	n,_,_:=r.length.Call(uintptr(unsafe.Pointer(xml)))
	if n==0||n>adVSSMaxXMLUnits{return nil,fmt.Errorf("VSS XML length outside bounds")}
	return encodeADVSSXML(unsafe.Slice(xml,int(n)))
}

// Retain the metadata documents for the exact selected writer instances
// from the same requester. Requery native instance/class identity before
// reading XML; never reconstruct writer XML from discovery JSON.
func (r *adCopyRequester) writerDocuments()(out []adVSSDocument,err error){
	if r.stage!="snapshot_mappings_observed"{return nil,fmt.Errorf("verified VSS snapshot mappings required")}
	selected:=map[string]string{}
	for _,c:=range r.components{selected[vssGUID(c.instance)]=vssGUID(c.writer)}
	if len(selected)==0{return nil,fmt.Errorf("no selected writer metadata")}
	var total int
	defer func(){if err!=nil{for _,d:=range out{clear(d.UTF16LE)};out=nil}}()
	for i,w:=range r.inventory.Writers{
		class,ok:=selected[w.InstanceID]
		if !ok{continue}
		if class!=w.WriterID{return out,fmt.Errorf("selected writer identity mismatch")}
		d,err:=r.writerDocument(uint32(i),w.InstanceID,class)
		if err!=nil{return out,err}
		if len(d.UTF16LE)>adVSSMaxXMLTotalBytes-total{clear(d.UTF16LE);return out,fmt.Errorf("aggregate VSS XML budget exceeded")}
		total+=len(d.UTF16LE)
		out=append(out,d)
		delete(selected,w.InstanceID)
	}
	if len(selected)!=0{return out,fmt.Errorf("selected writer XML missing")}
	sort.Slice(out,func(i,j int)bool{return out[i].InstanceID<out[j].InstanceID})
	return out,nil
}

func (r *adCopyRequester) writerDocument(index uint32,instanceID,writerID string)(out adVSSDocument,err error){
	var instance,reported,writer syscall.GUID
	var meta *vssInterface
	hr:=r.call(vssGetWriterMetadata,uintptr(index),uintptr(unsafe.Pointer(&instance)),uintptr(unsafe.Pointer(&meta)))
	if err:=vssOK("GetWriterMetadata",hr);err!=nil{return out,err}
	if meta==nil||meta.vtable==nil{return out,fmt.Errorf("missing writer metadata")}
	defer meta.release()
	var name *uint16
	var usage,source uint32
	hr,_,_=syscall.SyscallN(meta.vtable[vssMetadataGetIdentity],uintptr(unsafe.Pointer(meta)),uintptr(unsafe.Pointer(&reported)),uintptr(unsafe.Pointer(&writer)),uintptr(unsafe.Pointer(&name)),uintptr(unsafe.Pointer(&usage)),uintptr(unsafe.Pointer(&source)))
	if name!=nil{defer r.free.Call(uintptr(unsafe.Pointer(name)))}
	if err:=vssOK("GetIdentity",hr);err!=nil{return out,err}
	if instance!=reported||vssGUID(instance)!=instanceID||vssGUID(writer)!=writerID{return out,fmt.Errorf("VSS writer XML identity changed")}
	xml,err:=r.readXML(meta,meta.vtable[vssMetadataSaveAsXML])
	if err!=nil{return out,err}
	return adVSSDocument{writerID,instanceID,xml},nil
}

// markComponentsSuccessful is a native primitive, not a decision that
// capture succeeded. The future coordinator must prove complete selected
// component data coverage and protected storage before calling it.
// No current executable invokes this method.
func (r *adCopyRequester) markComponentsSuccessful()error{
	if r.stage!="snapshot_mappings_observed"||len(r.components)==0{return fmt.Errorf("VSS snapshot not ready for component results")}
	r.stage="component_results_attempted"
	for _,c:=range r.components{
		var path *uint16
		var err error
		if c.path!=""{path,err=syscall.UTF16PtrFromString(c.path);if err!=nil{return err}}
		name,err:=syscall.UTF16PtrFromString(c.name)
		if err!=nil{return err}
		instance,writer:=[2]uint64{},[2]uint64{}
		*(*syscall.GUID)(unsafe.Pointer(&instance[0]))=c.instance
		*(*syscall.GUID)(unsafe.Pointer(&writer[0]))=c.writer
		hr:=r.call(vssSetBackupSucceeded,uintptr(unsafe.Pointer(&instance[0])),uintptr(unsafe.Pointer(&writer[0])),uintptr(c.kind),uintptr(unsafe.Pointer(path)),uintptr(unsafe.Pointer(name)),1)
		runtime.KeepAlive(&instance);runtime.KeepAlive(&writer);runtime.KeepAlive(path);runtime.KeepAlive(name)
		if err:=vssOK("SetBackupSucceeded",hr);err!=nil{return err}
	}
	r.stage="component_results_recorded"
	return nil
}

// Save the final Backup Components Document only after PostSnapshot and
// the component result flags have been recorded. Do not persist it in
// plaintext. The caller must append it to protected recovery storage.
func (r *adCopyRequester) requesterDocument()([]byte,error){
	if r.stage!="component_results_recorded"{return nil,fmt.Errorf("VSS component results not recorded")}
	b,err:=r.readXML(r.backup,backupSlot(r.backup,vssSaveAsXML))
	if err!=nil{return nil,err}
	r.stage="requester_document_observed"
	return b,nil
}

// The caller must independently verify and persist the final package,
// including requester XML, before invoking this internal boundary.
// A nil or failed persistence gate never emits BackupComplete.
// Callback success is not independently established durability; this
// primitive is deliberately unreachable until coordinator integration.
func (r *adCopyRequester) complete(persisted func()error)error{
	if r.stage!="requester_document_observed"||persisted==nil{return fmt.Errorf("final VSS document and persistence gate required")}
	if err:=persisted();err!=nil{return err}
	r.stage="backup_complete_attempted"
	if err:=r.async(vssBackupComplete,"BackupComplete");err!=nil{return err}
	// BackupComplete has happened even if subsequent status fails. Never
	// report AbortBackup as undoing that event.
	r.stage="backup_complete_event_observed"
	if _,err:=r.writerStatus("backup_complete");err!=nil{return err}
	r.stage="backup_complete_writer_status_observed"
	return nil
}

func adVSSAbortRequired(stage string)bool{
	switch stage{
	case "initializing","metadata_ready","backup_complete_event_observed","backup_complete_writer_status_observed","released_cleanup_unverified":
		return false
	default:return true
	}
}
