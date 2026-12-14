// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// Observe the signed scope using metadata from the active capture
// requester. Do not call DiscoverVSSComponents again in this process:
// COM security is process-wide, and instance IDs are session-specific.
func inspectADSameSessionContract(inventory ad.VSSInventory,job ADCaptureJob)(ADCaptureContract,error){
	return inspectADSameSessionContractWithHistory(inventory,job,adClosedHistory{})
}

func inspectADSameSessionContractWithHistory(inventory ad.VSSInventory,job ADCaptureJob,history adClosedHistory)(ADCaptureContract,error){
	meta,err:=ad.DiscoverRecoveryMetadata()
	if err!=nil{return ADCaptureContract{},err}
	c,err:=buildADRecoveryScopeCandidate(inventory,meta,expandSourcePath,resolveSource)
	if err!=nil{return ADCaptureContract{},err}
	// Use the already assigned backup/security rights for bounded filesystem
	// discovery as well as capture. Keep the VSS COM thread and the DNS
	// provider outside this temporary impersonation token.
	var preview ADFilePreview
	err=withADReadToken(func()error{
		boundary,err:=inspectADRecursiveMounts(c,enumerateADMountedFolders)
		if err!=nil{return err}
		preview,err=buildADFilePreview(boundary,expandSourcePath,resolveSource,readADPreviewDirectory)
		if err!=nil{return err}
		preview.Junctions,err=observeADJunctions(preview,readADJunction)
		return err
	})
	if err!=nil{return ADCaptureContract{},err}
	services,err:=InspectADDirectoryServices()
	if err!=nil{return ADCaptureContract{},err}
	out,err:=assembleADCaptureContract(preview,services)
	if err!=nil{return out,err}
	dest,err:=inspectADDestinationWithHistory(c,job.DestinationDrive,job.MinimumAvailableBytes,history)
	if err!=nil{return out,err}
	out.Destination=&dest
	_,out.ScopeCandidateSHA256,err=BuildADCaptureScopeCandidate(out)
	if err!=nil{return out,err}
	out.ScopeCandidateState="draft_projection_observed_not_approved"
	out.ObservedUTC=time.Now().UTC()
	return out,nil
}

// Connect the verified native maps, same-session inventory and writer
// XML to the encrypted package writer. This does not authorize capture,
// assert all directory-service coverage, or permit BackupComplete.
func captureADSessionPackage(w *adPackageWriter,contract ADCaptureContract,maps []ad.ADCopySnapshot,docs []ad.ADCopyDocument,maxObjectBytes uint64)(out adSnapshotCapturePlan,err error){
	stage:="shadow_capture_binding"
	defer func(){if err!=nil{if w!=nil{w.abort()};err=wrapADShadowStage(stage,err)}}()
	if w==nil{return out,fmt.Errorf("AD package writer required")}
	if contract.ScopeCandidateSHA256!=w.manifest.ScopeSHA256||contract.ScopeCandidateState!="draft_projection_observed_not_approved"{
		return out,fmt.Errorf("same-session scope differs from package")
	}
	sources:=make([]adShadowSource,0,len(maps))
	for _,m:=range maps{sources=append(sources,adShadowSource{m.VolumeGUID,m.Device,m.SetID,m.SnapshotID})}
	stage="shadow_reader_init"
	r,err:=newADShadowReader(sources,checkADShadowDirectory,readADDirectoryAtPath)
	if err!=nil{return out,err}
	p:=contract.Preview
	stage="shadow_read_token"
	err=withADReadToken(func()error{
		i,e:=inventoryADSnapshot(p.Boundary,p.Exclusions,r)
		if e!=nil{return wrapADShadowStage("shadow_inventory",e)}
		out,e=w.addSnapshotInventory(r,i,maxObjectBytes)
		return e
	})
	if err!=nil{return out,err}
	stage="shadow_writer_documents"
	expected:=map[string]string{}
	for _,x:=range p.Boundary.Candidate.SelectedWriters{
		if _,ok:=expected[x.InstanceID];ok{return out,fmt.Errorf("duplicate selected writer identity")}
		expected[x.InstanceID]=x.WriterID
	}
	for _,d:=range docs{
		class,ok:=expected[d.InstanceID]
		if !ok||class!=d.WriterID||len(d.UTF16LE)==0||len(d.UTF16LE)%2!=0{
			return out,fmt.Errorf("unexpected writer recovery document")
		}
		if err:=w.addMetadata("writer_xml","writer/"+d.InstanceID,d.UTF16LE);err!=nil{return out,err}
		delete(expected,d.InstanceID)
	}
	if len(expected)!=0{return out,fmt.Errorf("selected writer recovery document absent")}
	// Record the observed service configuration as evidence, not a
	// substitute for actual DNS/registry/service recovery data.
	stage="shadow_service_metadata"
	b,err:=json.Marshal(contract.Services)
	if err!=nil{return out,err}
	defer clear(b)
	if err:=w.addMetadata("directory_services","directory_services",b);err!=nil{return out,err}
	return out,nil
}

// Until full component coverage is independently established, no
// recovery-side coordinator may return success for ConfirmCoverage.
// Do not turn a clean file inventory or service observation into a
// claim that AD can be recovered.
func confirmADCompleteComponentCoverage(plan adSnapshotCapturePlan)error{
	return fmt.Errorf("complete AD component recovery coverage not established (inventory state %s)",plan.State)
}

// ADScopeDiagnostics contains only digests and counts, never raw source
// paths, registry values, writer XML, or protected file contents.
type ADScopeDiagnostics struct {
	ClosedHistoryCount int `json:"closed_history_count"`
	ScopeSHA256 string `json:"scope_sha256"`
	Sections map[string]string `json:"sections"`
	WriterBlockers int `json:"writer_blockers"`
	ServiceBlockers int `json:"service_blockers"`
	DNSState string `json:"dns_state"`
	DNSDiagnostic string `json:"dns_diagnostic,omitempty"`
	MountStates map[string]int `json:"mount_states"`
	JunctionStates map[string]int `json:"junction_states"`
	PreviewIssueStates map[string]int `json:"preview_issue_states"`
}
func InspectADScopeDigests(c ADCaptureContract)(out ADScopeDiagnostics,err error){
	scope,hash,err:=BuildADCaptureScopeCandidate(c)
	if err!=nil{return out,err}
	raw,err:=json.Marshal(scope)
	if err!=nil{return out,err}
	var fields map[string]json.RawMessage
	if err:=json.Unmarshal(raw,&fields);err!=nil{return out,err}
	out.ScopeSHA256=hash
	out.Sections=make(map[string]string,len(fields))
	for name,b:=range fields{out.Sections[name]=digest(b)}
	out.WriterBlockers=len(c.Preview.Boundary.Candidate.Blockers)
	out.ServiceBlockers=len(c.Services.Blockers)
	out.DNSState=c.Services.DNSState
	for _,v:=range c.Services.Blockers{
		const prefix="DNS provider: DNS management provider failed: "
		if strings.HasPrefix(v,prefix){
			// The DNS subprocess diagnostic is constrained to fixed stage/category codes.
			d:=strings.TrimPrefix(v,prefix)
			if validADDNSDiagnostic(d){out.DNSDiagnostic=d}
		}
	}
	out.MountStates=make(map[string]int)
	for _,v:=range c.Preview.Boundary.VolumeMounts{out.MountStates[v.State]++}
	out.JunctionStates=make(map[string]int)
	for _,v:=range c.Preview.Junctions{out.JunctionStates[v.State]++}
	out.PreviewIssueStates=make(map[string]int)
	for _,v:=range c.Preview.Issues{out.PreviewIssueStates[v.Reason]++}
	return out,nil
}

// InspectADWorkerFullScope does not admit a job, access signing keys,
// reserve state, define a snapshot or publish any data to the destination.
func InspectADWorkerFullScope(sid,drive string,minimum uint64)(out ADScopeDiagnostics,err error){
	if _,err:=ObserveWorkerIdentity(sid);err!=nil{return out,err}
	lock,err:=acquireSharedCaptureLock(sid)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,lock.close())}()
	err=ad.InspectADFullCandidateMetadata(func(inventory ad.VSSInventory)error{
		history,err:=inspectADClosedHistory(sid)
		if err!=nil{return &adAdmissionStageError{"reconciled_operation_history",err}}
		c,err:=inspectADSameSessionContractWithHistory(inventory,ADCaptureJob{DestinationDrive:drive,MinimumAvailableBytes:minimum},history)
		if err!=nil{return err}
		out,err=InspectADScopeDigests(c)
		out.ClosedHistoryCount=len(history.operations)
		return err
	})
	return out,err
}
