// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"errors"
	"fmt"
	"sort"
)

// ADCopySnapshot is a transfer record from the native requester, not an
// external request. Device is empty before DoSnapshotSet.
type ADCopySnapshot struct {
	VolumeGUID string
	SetID string
	SnapshotID string
	Device string
}

// ADCopyDocument holds exact native BSTR code units (UTF-16LE).
type ADCopyDocument struct {
	WriterID string
	InstanceID string
	UTF16LE []byte
}

// ADCopySessionHooks are internal package boundaries. No CLI or service
// exposes this coordinator. ReviewAndReserve must verify authorization and
// hold exclusive ownership until RunADCopySession returns. Journal must
// durably persist all IDs before preparation. Capture must read only these
// mapped shadows and retain writer documents. ConfirmCoverage must prove
// every selected component is covered, not merely a successful file scan.
// Persist must include the final requester document and verify persistence.
type ADCopySessionHooks struct {
	ReviewAndReserve func(VSSInventory)([]string,error)
	Journal func([]ADCopySnapshot)error
	Capture func([]ADCopySnapshot,[]ADCopyDocument)error
	ConfirmCoverage func()error
	Persist func([]byte)error
}

// ADCopyCandidateHooks captures actual bytes for engineering acceptance only.
// It never marks components successful or dispatches BackupComplete.
type ADCopyCandidateHooks struct {
	ReviewAndReserve func(VSSInventory)([]string,error)
	Journal func([]ADCopySnapshot)error
	Capture func([]ADCopySnapshot,[]ADCopyDocument)error
	PersistCandidate func([]byte)error
}

type ADCopySessionResult struct {
	Stage string
	CleanupState string
}

type adCopySessionOps struct {
	inventory VSSInventory
	selectComponents func()error
	define func([]string)([]ADCopySnapshot,error)
	prepare func()error
	snapshot func()error
	mappings func()([]ADCopySnapshot,error)
	documents func()([]ADCopyDocument,error)
	markSuccessful func()error
	requesterDocument func()([]byte,error)
	candidateDocument func()([]byte,error)
	complete func(func()error)error
	close func()error
}

func validateADCopyHooks(h ADCopySessionHooks)error{
	if h.ReviewAndReserve==nil||h.Journal==nil||h.Capture==nil||h.ConfirmCoverage==nil||h.Persist==nil{
		return fmt.Errorf("all AD capture execution gates are required")
	}
	return nil
}

func validateADCopySnapshotIDs(volumes []string,ids []ADCopySnapshot,mapped bool)error{
	if err:=validateADSnapshotVolumes(volumes);err!=nil{return err}
	if len(ids)!=len(volumes){return fmt.Errorf("incomplete snapshot identity set")}
	want:=map[string]bool{}
	for _,v:=range volumes{want[v]=true}
	seen,devices:=map[string]bool{},map[string]bool{}
	set:=ids[0].SetID
	if _,err:=parseADNativeGUID(set);err!=nil{return err}
	for _,s:=range ids{
		if !want[s.VolumeGUID]||s.SetID!=set||s.SnapshotID==set||seen[s.SnapshotID]{
			return fmt.Errorf("conflicting snapshot identity set")
		}
		if _,err:=parseADNativeGUID(s.SnapshotID);err!=nil{return err}
		if mapped{
			if !validADShadowDevice(s.Device)||devices[s.Device]{return fmt.Errorf("invalid shadow mapping")}
			devices[s.Device]=true
		}else if s.Device!=""{return fmt.Errorf("unexpected pre-snapshot device")}
		delete(want,s.VolumeGUID)
		seen[s.SnapshotID]=true
	}
	return nil
}

func matchADCopySnapshotIDs(before,after []ADCopySnapshot)error{
	if len(before)!=len(after){return fmt.Errorf("snapshot membership changed")}
	want:=map[string]ADCopySnapshot{}
	for _,s:=range before{want[s.VolumeGUID]=s}
	for _,s:=range after{
		b,ok:=want[s.VolumeGUID]
		if !ok||b.SetID!=s.SetID||b.SnapshotID!=s.SnapshotID{return fmt.Errorf("mapped snapshot differs from journaled identity")}
		delete(want,s.VolumeGUID)
	}
	if len(want)!=0{return fmt.Errorf("journaled snapshot missing")}
	return nil
}

// RunADCopySession uses a single native COM requester and synchronous
// callbacks on its locked OS thread. It must run in a dedicated process
// that has not already initialized unrelated COM security. It does not
// establish authorization by itself: the hooks are trusted internal
// integration boundaries, not supplied user commands.
func RunADCopySession(h ADCopySessionHooks)(ADCopySessionResult,error){
	if err:=validateADCopyHooks(h);err!=nil{return ADCopySessionResult{},err}
	ops,err:=openADCopySessionOps()
	if err!=nil{return ADCopySessionResult{Stage:"requester_open_failed",CleanupState:"unverified"},err}
	return runADCopySession(ops,h)
}

func openADCopySessionOps()(adCopySessionOps,error){return openADSessionOpsForMode(false)}

func openADSessionOpsForMode(fullCandidate bool)(adCopySessionOps,error){
	r,err:=openADRequesterForMode(fullCandidate)
	if err!=nil{return adCopySessionOps{},err}
	ops:=adCopySessionOps{
		inventory:r.inventory,
		selectComponents:r.addComponents,
		define:func(volumes []string)([]ADCopySnapshot,error){
			if err:=r.startSnapshotSet(volumes);err!=nil{return nil,err}
			out:=make([]ADCopySnapshot,0,len(r.snapshots))
			for v,id:=range r.snapshots{out=append(out,ADCopySnapshot{VolumeGUID:v,SetID:vssGUID(r.set),SnapshotID:vssGUID(id)})}
			sort.Slice(out,func(i,j int)bool{return out[i].VolumeGUID<out[j].VolumeGUID})
			return out,nil
		},
		prepare:r.prepare,snapshot:r.snapshot,
		mappings:func()([]ADCopySnapshot,error){
			m,err:=r.snapshotMappings()
			if err!=nil{return nil,err}
			out:=make([]ADCopySnapshot,0,len(m))
			for _,s:=range m{out=append(out,ADCopySnapshot{s.Volume,vssGUID(s.Set),vssGUID(s.Snapshot),s.Device})}
			return out,nil
		},
		documents:func()([]ADCopyDocument,error){
			d,err:=r.writerDocuments()
			if err!=nil{return nil,err}
			out:=make([]ADCopyDocument,0,len(d))
			for _,x:=range d{out=append(out,ADCopyDocument{x.WriterID,x.InstanceID,x.UTF16LE})}
			return out,nil
		},
		markSuccessful:r.markComponentsSuccessful,requesterDocument:r.requesterDocument,
		candidateDocument:func()([]byte,error){
			if r.stage!="snapshot_mappings_observed"{return nil,fmt.Errorf("candidate snapshot mappings required")}
			return r.readXML(r.backup,backupSlot(r.backup,vssSaveAsXML))
		},
		complete:r.complete,close:r.close,
	}
	if fullCandidate{
		// Do not expose successful completion operations in FULL candidate mode.
		ops.markSuccessful=nil;ops.requesterDocument=nil;ops.complete=nil
	}
	return ops,nil
}

// RunADCopyCandidateSession intentionally leaves VSS success flags unset.
// Caller must authorize the candidate operation and retain exclusive custody.
func RunADCopyCandidateSession(h ADCopyCandidateHooks)(ADCopySessionResult,error){return runNativeADCandidate(h,false)}

// RunADFullWriterCandidateSession requires a separately authorized FULL
// candidate operation. It never reports successful backup completion.
func RunADFullWriterCandidateSession(h ADCopyCandidateHooks)(ADCopySessionResult,error){return runNativeADCandidate(h,true)}

func runNativeADCandidate(h ADCopyCandidateHooks,fullCandidate bool)(ADCopySessionResult,error){
	if h.ReviewAndReserve==nil||h.Journal==nil||h.Capture==nil||h.PersistCandidate==nil{return ADCopySessionResult{},fmt.Errorf("all AD candidate capture gates required")}
	ops,err:=openADSessionOpsForMode(fullCandidate)
	if err!=nil{return ADCopySessionResult{Stage:"requester_open_failed",CleanupState:"unverified"},err}
	return runADCopyCandidateSession(ops,h)
}

func runADCopyCandidateSession(o adCopySessionOps,h ADCopyCandidateHooks)(ADCopySessionResult,error){
	return runADCopySessionMode(o,ADCopySessionHooks{ReviewAndReserve:h.ReviewAndReserve,Journal:h.Journal,Capture:h.Capture},h.PersistCandidate)
}

// Single-use sequence, also exercised with fake native operations. A
// failure never advances to the following stage. Cleanup is always tried;
// success of release is not proof that a pending provider operation ended.
func runADCopySession(o adCopySessionOps,h ADCopySessionHooks)(out ADCopySessionResult,err error){
	return runADCopySessionMode(o,h,nil)
}

func runADCopySessionMode(o adCopySessionOps,h ADCopySessionHooks,persistCandidate func([]byte)error)(out ADCopySessionResult,err error){
	out=ADCopySessionResult{Stage:"metadata_ready",CleanupState:"not_performed"}
	defer func(){
		e:=o.close()
		err=errors.Join(err,e)
		out.CleanupState="requester_released_cleanup_durability_unverified"
		if e!=nil{out.CleanupState="cleanup_failed_or_unknown"}
	}()
	if persistCandidate==nil{
		if err:=validateADCopyHooks(h);err!=nil{return out,err}
	}else if h.ReviewAndReserve==nil||h.Journal==nil||h.Capture==nil||o.candidateDocument==nil{
		return out,fmt.Errorf("incomplete AD candidate execution gates")
	}
	volumes,err:=h.ReviewAndReserve(o.inventory)
	if err!=nil{return out,err}
	volumes=append([]string(nil),volumes...)
	if err:=validateADSnapshotVolumes(volumes);err!=nil{return out,err}
	out.Stage="review_and_reservation_returned"
	if err:=o.selectComponents();err!=nil{return out,err}
	ids,err:=o.define(volumes)
	if err!=nil{return out,err}
	if err:=validateADCopySnapshotIDs(volumes,ids,false);err!=nil{return out,err}
	out.Stage="snapshot_ids_defined"
	if err:=h.Journal(append([]ADCopySnapshot(nil),ids...));err!=nil{return out,err}
	out.Stage="snapshot_journal_returned"
	if err:=o.prepare();err!=nil{return out,err}
	out.Stage="prepared"
	if err:=o.snapshot();err!=nil{return out,err}
	out.Stage="snapshot_created"
	mapped,err:=o.mappings()
	if err!=nil{return out,err}
	if err:=validateADCopySnapshotIDs(volumes,mapped,true);err!=nil{return out,err}
	if err:=matchADCopySnapshotIDs(ids,mapped);err!=nil{return out,err}
	out.Stage="snapshot_mappings_verified"
	docs,err:=o.documents()
	if err!=nil{return out,err}
	defer func(){for _,d:=range docs{clear(d.UTF16LE)}}()
	if err:=h.Capture(mapped,docs);err!=nil{return out,err}
	out.Stage="capture_returned"
	if persistCandidate!=nil{
		b,err:=o.candidateDocument()
		if err!=nil{return out,err}
		defer clear(b)
		if err:=persistCandidate(b);err!=nil{return out,err}
		out.Stage="candidate_package_persisted_backup_complete_not_dispatched"
		return out,nil
	}
	if err:=h.ConfirmCoverage();err!=nil{return out,err}
	out.Stage="coverage_gate_returned"
	if err:=o.markSuccessful();err!=nil{return out,err}
	out.Stage="component_results_recorded"
	b,err:=o.requesterDocument()
	if err!=nil{return out,err}
	defer clear(b)
	out.Stage="requester_document_observed"
	if err:=o.complete(func()error{
		if err:=h.Persist(b);err!=nil{return err}
		out.Stage="persistence_gate_returned"
		return nil
	});err!=nil{return out,err}
	out.Stage="backup_complete_writer_status_observed"
	return out,nil
}

// InspectADFullCandidateMetadata observes the same requester metadata as
// FULL candidate execution, without selecting components, defining a
// snapshot set, preparing writers or invoking any capture hook.
func InspectADFullCandidateMetadata(inspect func(VSSInventory)error)(err error){
	if inspect==nil{return fmt.Errorf("metadata observer required")}
	ops,err:=openADSessionOpsForMode(true)
	if err!=nil{return err}
	defer func(){err=errors.Join(err,ops.close())}()
	return inspect(ops.inventory)
}
