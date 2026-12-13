// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// Observe the signed scope using metadata from the active capture
// requester. Do not call DiscoverVSSComponents again in this process:
// COM security is process-wide, and instance IDs are session-specific.
func inspectADSameSessionContract(inventory ad.VSSInventory,job ADCaptureJob)(ADCaptureContract,error){
	meta,err:=ad.DiscoverRecoveryMetadata()
	if err!=nil{return ADCaptureContract{},err}
	c,err:=buildADRecoveryScopeCandidate(inventory,meta,expandSourcePath,resolveSource)
	if err!=nil{return ADCaptureContract{},err}
	boundary,err:=inspectADRecursiveMounts(c,enumerateADMountedFolders)
	if err!=nil{return ADCaptureContract{},err}
	preview,err:=buildADFilePreview(boundary,expandSourcePath,resolveSource,readADPreviewDirectory)
	if err!=nil{return ADCaptureContract{},err}
	preview.Junctions,err=observeADJunctions(preview,readADJunction)
	if err!=nil{return ADCaptureContract{},err}
	services,err:=InspectADDirectoryServices()
	if err!=nil{return ADCaptureContract{},err}
	out,err:=assembleADCaptureContract(preview,services)
	if err!=nil{return out,err}
	dest,err:=inspectADDestination(c,job.DestinationDrive,job.MinimumAvailableBytes)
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
	if w==nil{return out,fmt.Errorf("AD package writer required")}
	defer func(){if err!=nil{w.abort()}}()
	if contract.ScopeCandidateSHA256!=w.manifest.ScopeSHA256||contract.ScopeCandidateState!="draft_projection_observed_not_approved"{
		return out,fmt.Errorf("same-session scope differs from package")
	}
	sources:=make([]adShadowSource,0,len(maps))
	for _,m:=range maps{sources=append(sources,adShadowSource{m.VolumeGUID,m.Device,m.SetID,m.SnapshotID})}
	r,err:=newADShadowReader(sources,checkADShadowDirectory,readADDirectoryAtPath)
	if err!=nil{return out,err}
	p:=contract.Preview
	err=withADReadToken(func()error{
		i,e:=inventoryADSnapshot(p.Boundary,p.Exclusions,r)
		if e!=nil{return e}
		out,e=w.addSnapshotInventory(r,i,maxObjectBytes)
		return e
	})
	if err!=nil{return out,err}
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
