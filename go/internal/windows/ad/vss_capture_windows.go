// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// IVssBackupComponents base interface slots, verified against vsbackup.h.
// On Windows amd64, by-value 16-byte GUID arguments are passed indirectly.
// No extended-interface methods are assumed by this requester.
const (
	vssSetBackupState=6
	vssAddComponent=13
	vssPrepareForBackup=14
	vssAbortBackup=15
	vssGatherWriterStatus=16
	vssGetWriterStatusCount=17
	vssFreeWriterStatus=18
	vssGetWriterStatus=19
	vssSetBackupSucceeded=20
	vssSaveAsXML=26
	vssBackupComplete=27
	vssSetContext=35
	vssStartSnapshotSet=36
	vssAddToSnapshotSet=37
	vssDoSnapshotSet=38
	vssDeleteSnapshots=39
	vssIsVolumeSupported=44
	vssCopyBackupType=5
	vssFullBackupType=1
	vssCopyBackupSchema=0x10
)

func parseADNativeGUID(s string)(syscall.GUID,error){
	var g syscall.GUID
	if len(s)!=36||s[8]!='-'||s[13]!='-'||s[18]!='-'||s[23]!='-'||s!=strings.ToLower(s){
		return g,fmt.Errorf("noncanonical VSS GUID")
	}
	b,err:=hex.DecodeString(strings.ReplaceAll(s,"-",""))
	if err!=nil||len(b)!=16{return g,fmt.Errorf("invalid VSS GUID")}
	g.Data1=binary.BigEndian.Uint32(b[:4])
	g.Data2=binary.BigEndian.Uint16(b[4:6])
	g.Data3=binary.BigEndian.Uint16(b[6:8])
	copy(g.Data4[:],b[8:])
	if g==(syscall.GUID{}){return g,fmt.Errorf("zero VSS GUID")}
	return g,nil
}

type adVSSExplicitComponent struct {
	instance,writer syscall.GUID
	kind uint32
	path,name string
}

// Only derive explicit components from this session's actual inventory.
// Reject copy-schema fallback before any PrepareForBackup event. This is
// deliberately stricter than VSS's default behavior.
// https://learn.microsoft.com/windows/win32/api/vss/ne-vss-vss_backup_type
func adVSSCopyComponents(inventory VSSInventory)([]adVSSExplicitComponent,error){return adVSSComponentsForMode(inventory,false)}

// FULL semantics are permitted only by the separate candidate coordinator.
// This never expands selection to all writers or the entire OS.
func adVSSComponentsForMode(inventory VSSInventory,fullCandidate bool)([]adVSSExplicitComponent,error){
	selection,err:=SelectADWriterCandidates(inventory)
	if err!=nil{return nil,err}
	if len(selection.Blockers)!=0||selection.State!="candidate_dependency_closure_observed"{
		return nil,fmt.Errorf("AD VSS selection blocked: %v",selection.Blockers)
	}
	byInstance:=map[string]VSSWriterObservation{}
	for _,w:=range inventory.Writers{byInstance[w.InstanceID]=w}
	out:=make([]adVSSExplicitComponent,0)
	for _,w:=range selection.Writers{
		meta,ok:=byInstance[w.InstanceID]
		if !ok||meta.WriterID!=w.WriterID{return nil,fmt.Errorf("selected VSS writer identity mismatch")}
		if !fullCandidate&&meta.BackupSchema&vssCopyBackupSchema==0{
			return nil,fmt.Errorf("selected VSS writer lacks explicit copy backup support: %s",w.WriterID)
		}
		instance,err:=parseADNativeGUID(w.InstanceID)
		if err!=nil{return nil,err}
		writer,err:=parseADNativeGUID(w.WriterID)
		if err!=nil{return nil,err}
		for _,c:=range w.Components{
			if c.Inclusion=="implicit_under_selectable_ancestor"{continue}
			if c.Inclusion!="explicit_candidate"||c.Ref.WriterID!=w.WriterID||c.Ref.InstanceID!=w.InstanceID{
				return nil,fmt.Errorf("invalid explicit VSS component")
			}
			out=append(out,adVSSExplicitComponent{instance,writer,c.Type,c.Ref.LogicalPath,c.Ref.Name})
		}
	}
	if len(out)==0{return nil,fmt.Errorf("no explicit AD VSS components")}
	return out,nil
}

// adCopyRequester is an internal one-use COM session. All methods, including
// close, run on the same locked OS thread. No current executable creates it.
type adCopyRequester struct {
	backup *vssInterface
	uninitialize,length,free *syscall.LazyProc
	metadata bool
	stage string
	set syscall.GUID
	snapshots map[string]syscall.GUID
	components []adVSSExplicitComponent
	inventory VSSInventory
}

func backupSlot(b *vssInterface,slot int)uintptr{
	return (*[45]uintptr)(unsafe.Pointer(b.vtable))[slot]
}

//go:uintptrescapes
func (r *adCopyRequester) call(slot int,args ...uintptr)uintptr{
	a:=append([]uintptr{uintptr(unsafe.Pointer(r.backup))},args...)
	hr,_,_:=syscall.SyscallN(backupSlot(r.backup,slot),a...)
	return hr
}

func (r *adCopyRequester) async(slot int,label string)error{
	var a *vssInterface
	hr:=r.call(slot,uintptr(unsafe.Pointer(&a)))
	runtime.KeepAlive(&a)
	if err:=vssOK(label,hr);err!=nil{return err}
	if a==nil||a.vtable==nil{return fmt.Errorf("%s returned null async interface",label)}
	defer a.release()
	hr,_,_ = syscall.SyscallN(a.vtable[vssAsyncWait],uintptr(unsafe.Pointer(a)),120000)
	waitErr:=vssOK(label+" Wait",hr)
	var status uint32
	hr,_,_ = syscall.SyscallN(a.vtable[vssAsyncQueryStatus],uintptr(unsafe.Pointer(a)),uintptr(unsafe.Pointer(&status)),0)
	queryErr:=vssOK(label+" QueryStatus",hr)
	if waitErr!=nil||queryErr!=nil||status==vssAsyncPending{
		rc,_,_:=syscall.SyscallN(a.vtable[vssAsyncCancel],uintptr(unsafe.Pointer(a)))
		return errors.Join(waitErr,queryErr,fmt.Errorf("%s completion not established: %#x",label,status),vssOK(label+" Cancel",rc))
	}
	if status!=vssAsyncFinished{return fmt.Errorf("%s incomplete: %#x",label,status)}
	return nil
}

// openADCopyRequester gathers metadata using the SAME object that will later
// select components and create the snapshot. Never reuse discovery instances
// from a different requester. This only initializes and gathers metadata.
func openADCopyRequester()(r *adCopyRequester,err error){return openADRequesterForMode(false)}

func openADRequesterForMode(fullCandidate bool)(r *adCopyRequester,err error){
	if unsafe.Sizeof(uintptr(0))!=8{return nil,fmt.Errorf("unsupported VSS ABI")}
	host,err:=DiscoverLocal()
	if err!=nil{return nil,err}
	dir,err:=systemDirectory()
	if err!=nil{return nil,err}
	ole:=syscall.NewLazyDLL(filepath.Join(dir,"ole32.dll"))
	automation:=syscall.NewLazyDLL(filepath.Join(dir,"oleaut32.dll"))
	vss:=syscall.NewLazyDLL(filepath.Join(dir,"vssapi.dll"))
	init,uninit,security:=ole.NewProc("CoInitializeEx"),ole.NewProc("CoUninitialize"),ole.NewProc("CoInitializeSecurity")
	create:=vss.NewProc("CreateVssBackupComponentsInternal")
	length,free:=automation.NewProc("SysStringLen"),automation.NewProc("SysFreeString")
	for _,p:=range []*syscall.LazyProc{init,uninit,security,create,length,free}{if err:=p.Find();err!=nil{return nil,err}}
	runtime.LockOSThread()
	hr,_,_:=init.Call(0,0)
	if err:=vssOK("CoInitializeEx",hr);err!=nil{runtime.UnlockOSThread();return nil,err}
	session:=&adCopyRequester{uninitialize:uninit,length:length,free:free,stage:"initializing",snapshots:map[string]syscall.GUID{}}
	defer func(){if err!=nil{err=errors.Join(err,session.close())}}()
	hr,_,_=security.Call(0,^uintptr(0),0,0,6,2,0,0,0)
	if err=vssOK("CoInitializeSecurity",hr);err!=nil{return nil,err}
	hr,_,_=create.Call(uintptr(unsafe.Pointer(&session.backup)))
	if err=vssOK("CreateVssBackupComponents",hr);err!=nil{return nil,err}
	if session.backup==nil||session.backup.vtable==nil{return nil,fmt.Errorf("null VSS requester")}
	if err=vssOK("InitializeForBackup",session.call(vssInitializeForBackup,0));err!=nil{return nil,err}
	if err=vssOK("SetContext",session.call(vssSetContext,0));err!=nil{return nil,err}
	backupType:=uintptr(vssCopyBackupType)
	if fullCandidate{backupType=vssFullBackupType}
	if err=vssOK("SetBackupState",session.call(vssSetBackupState,1,0,backupType,0));err!=nil{return nil,err}
	if err=session.async(vssGatherWriterMetadata,"GatherWriterMetadata");err!=nil{return nil,err}
	session.metadata=true
	var count uint32
	hr=session.call(vssGetWriterMetadataCount,uintptr(unsafe.Pointer(&count)))
	runtime.KeepAlive(&count)
	if err=vssOK("GetWriterMetadataCount",hr);err!=nil{return nil,err}
	if count==0||count>vssWriterLimit{return nil,fmt.Errorf("unexpected VSS writer count")}
	budget:=vssMetadataBudget{entries:65536,units:8*1024*1024}
	seen:=map[string]bool{}
	writers:=make([]VSSWriterObservation,0,count)
	for i:=uint32(0);i<count;i++{
		w,e:=readVSSWriter(session.backup,i,length,free,true,&budget)
		if e!=nil{return nil,e}
		if seen[w.InstanceID]{return nil,fmt.Errorf("duplicate writer instance")}
		seen[w.InstanceID]=true
		writers=append(writers,w)
	}
	session.inventory=VSSInventory{ObservedUTC:time.Now().UTC(),Host:host,Writers:writers,
		State:"writer_metadata_observed_coverage_unverified",CaptureState:"not_performed",RecoveryState:"not_performed"}
	session.components,err=adVSSComponentsForMode(session.inventory,fullCandidate)
	if err!=nil{return nil,err}
	session.stage="metadata_ready"
	return session,nil
}

func (r *adCopyRequester) addComponents()error{
	if r.stage!="metadata_ready"{return fmt.Errorf("VSS metadata not ready")}
	r.stage="selection_incomplete"
	for _,c:=range r.components{
		var path *uint16
		var err error
		if c.path!=""{path,err=syscall.UTF16PtrFromString(c.path);if err!=nil{return err}}
		name,err:=syscall.UTF16PtrFromString(c.name)
		if err!=nil{return err}
		// Explicitly aligned GUID storage for the Windows x64 ABI.
		instance,writer:=[2]uint64{},[2]uint64{}
		*(*syscall.GUID)(unsafe.Pointer(&instance[0]))=c.instance
		*(*syscall.GUID)(unsafe.Pointer(&writer[0]))=c.writer
		hr:=r.call(vssAddComponent,uintptr(unsafe.Pointer(&instance[0])),uintptr(unsafe.Pointer(&writer[0])),uintptr(c.kind),uintptr(unsafe.Pointer(path)),uintptr(unsafe.Pointer(name)))
		runtime.KeepAlive(&instance);runtime.KeepAlive(&writer);runtime.KeepAlive(path);runtime.KeepAlive(name)
		if err:=vssOK("AddComponent",hr);err!=nil{return err}
	}
	r.stage="components_selected"
	return nil
}

// validateADSnapshotVolumes accepts only exact local GUID roots, never drive
// letters, UNC paths, arbitrary device paths or repeated volume identities.
func validateADSnapshotVolumes(volumes []string)error{
	if len(volumes)==0||len(volumes)>64{return fmt.Errorf("invalid snapshot volume count")}
	seen:=map[string]bool{}
	for _,v:=range volumes{
		if len(v)!=49||!strings.HasPrefix(v,`\\?\Volume{`)||!strings.HasSuffix(v,`}\`){return fmt.Errorf("invalid VSS volume root")}
		if _,err:=parseADNativeGUID(v[11:47]);err!=nil{return err}
		if seen[v]{return fmt.Errorf("duplicate VSS volume")}
		seen[v]=true
	}
	return nil
}

// startSnapshotSet takes an already reviewed source set; it cannot infer
// completeness from the paths. Its future caller must revalidate scope
// using this requester inventory, and persist the exact set and snapshot
// IDs before PrepareForBackup or DoSnapshotSet.
func (r *adCopyRequester) startSnapshotSet(volumes []string)error{
	if r.stage!="components_selected"{return fmt.Errorf("VSS components not selected")}
	if err:=r.defineNativeSnapshotSet(volumes);err!=nil{return err}
	r.stage="snapshot_set_defined"
	return nil
}

// defineNativeSnapshotSet shares the exact native identity and support
// checks with the isolated no-writer lab fixture. The caller owns the
// lifecycle/authorization gates; this function only defines the set, and
// never calls PrepareForBackup or DoSnapshotSet.
func (r *adCopyRequester) defineNativeSnapshotSet(volumes []string)error{
	if r.set!=(syscall.GUID{})||len(r.snapshots)!=0{return fmt.Errorf("VSS snapshot set already defined")}
	if err:=validateADSnapshotVolumes(volumes);err!=nil{return err}
	for _,v:=range volumes{
		observation:=queryVSSVolumeSupport(r.backup,v)
		if observation.State!=VSSVolumeSupportObserved{
			return fmt.Errorf("source volume VSS capability not established: %s %s",v,observation.Diagnostic)
		}
	}
	r.stage="snapshot_set_incomplete"
	hr:=r.call(vssStartSnapshotSet,uintptr(unsafe.Pointer(&r.set)))
	runtime.KeepAlive(r)
	if err:=vssOK("StartSnapshotSet",hr);err!=nil{return err}
	if r.set==(syscall.GUID{}){return fmt.Errorf("zero snapshot set identity")}
	seen:=map[syscall.GUID]bool{}
	for _,v:=range volumes{
		p,err:=syscall.UTF16PtrFromString(v)
		if err!=nil{return err}
		provider:=[2]uint64{}
		var snapshot syscall.GUID
		hr:=r.call(vssAddToSnapshotSet,uintptr(unsafe.Pointer(p)),uintptr(unsafe.Pointer(&provider[0])),uintptr(unsafe.Pointer(&snapshot)))
		runtime.KeepAlive(p);runtime.KeepAlive(&provider);runtime.KeepAlive(&snapshot)
		if err:=vssOK("AddToSnapshotSet",hr);err!=nil{return err}
		if snapshot==(syscall.GUID{})||snapshot==r.set||seen[snapshot]{return fmt.Errorf("invalid snapshot identity")}
		seen[snapshot]=true
		r.snapshots[v]=snapshot
	}
	return nil
}

func (r *adCopyRequester) prepare()error{
	if r.stage!="snapshot_set_defined"{return fmt.Errorf("snapshot set not defined")}
	r.stage="prepare_attempted"
	if err:=r.async(vssPrepareForBackup,"PrepareForBackup");err!=nil{return err}
	r.stage="prepared"
	if _,err:=r.writerStatus("prepared");err!=nil{return err}
	r.stage="prepared_writer_status_observed"
	return nil
}

func (r *adCopyRequester) snapshot()error{
	if r.stage!="prepared_writer_status_observed"{return fmt.Errorf("VSS preparation and writer status not established")}
	r.stage="snapshot_attempted"
	if err:=r.async(vssDoSnapshotSet,"DoSnapshotSet");err!=nil{return err}
	r.stage="snapshot_created_writer_status_unverified"
	if _,err:=r.writerStatus("snapshot_created");err!=nil{return err}
	r.stage="snapshot_writer_status_observed"
	return nil
}

// close aborts an unfinished backup and releases its auto-release requester.
// Verify absence of each known owned snapshot before release. Durable
// cleanup evidence and async-interruption reconciliation remain pending.
// A confirmed BackupComplete event is not followed by AbortBackup.
func (r *adCopyRequester) close()error{
	if r==nil||r.uninitialize==nil{return fmt.Errorf("VSS session already closed")}
	defer runtime.UnlockOSThread()
	defer r.uninitialize.Call()
	var err error
	if r.backup!=nil&&r.backup.vtable!=nil{
		if adVSSAbortRequired(r.stage){
			err=vssOK("AbortBackup",r.call(vssAbortBackup))
		}
		if len(r.snapshots)>0{err=errors.Join(err,r.deleteOwnedSnapshots())}
		if r.metadata{err=errors.Join(err,vssOK("FreeWriterMetadata",r.call(vssFreeWriterMetadata)))}
		r.backup.release()
	}
	r.backup=nil
	r.uninitialize=nil
	r.stage="released_cleanup_unverified"
	return err
}
