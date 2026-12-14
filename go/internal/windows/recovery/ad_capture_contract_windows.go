// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADCaptureContract is the versioned observation envelope for the initial
// local AD profile. No current state of this contract permits execution.
type ADCaptureContract struct {
	Schema string `json:"schema"`
	ObservedUTC time.Time `json:"observed_utc"`
	Preview ADFilePreview `json:"file_preview"`
	Services ADDirectoryServicesObservation `json:"directory_services"`
	Destination *ADDestinationObservation `json:"destination,omitempty"`
	Gates []ADCaptureGate `json:"gates"`
	ScopeCandidateSHA256 string `json:"scope_candidate_sha256,omitempty"`
	ScopeCandidateState string `json:"scope_candidate_state"`
	State string `json:"state"`
	AuthorizationState string `json:"authorization_state"`
	CaptureState string `json:"capture_state"`
}

type ADCaptureGate struct {
	Name string `json:"name"`
	State string `json:"state"`
	Reason string `json:"reason"`
}

// ADDestinationObservation is a provisional read-only storage check. It
// cannot establish all required source or boot/system volume identities.
type ADDestinationObservation struct {
	Target Target `json:"target"`
	Layout DiskLayout `json:"layout"`
	ObservedSourceVolumes []Target `json:"observed_source_volumes"`
	ObservedSourceLayouts []DiskLayout `json:"observed_source_layouts"`
	MinimumAvailableBytes uint64 `json:"minimum_available_bytes"`
	State string `json:"state"`
}

// InspectADCaptureContract runs the consolidated discovery once. An empty
// target means no destination access whatsoever. A nonempty target is
// optional read-only inspection, never a storage reservation.
func InspectADCaptureContract(target string, minimum uint64) (ADCaptureContract,error) {
	if (target=="") != (minimum==0) {
		return ADCaptureContract{},fmt.Errorf("target and minimum capacity must be supplied together")
	}
	if target!="" {
		if _,err:=driveRoot(target);err!=nil{return ADCaptureContract{},err}
	}
	preview,err:=InspectADFilePreview()
	if err!=nil{return ADCaptureContract{},err}
	services,err:=InspectADDirectoryServices()
	if err!=nil{return ADCaptureContract{},err}
	out,err:=assembleADCaptureContract(preview,services)
	if err!=nil{return ADCaptureContract{},err}
	if target!="" {
		d,err:=inspectADDestination(preview.Boundary.Candidate,target,minimum)
		if err!=nil {
			out.Gates=append(out.Gates,ADCaptureGate{"destination_observation","blocked",err.Error()})
		}else{
			out.Destination=&d
			out.Gates=append(out.Gates,ADCaptureGate{"destination_observation","observed_partial","Fresh dedicated storage separated from observed source and Windows volumes; full critical-volume exclusion unestablished."})
		}
	}else{
		out.Gates=append(out.Gates,ADCaptureGate{"destination_observation","not_performed","No destination requested."})
	}
	_,out.ScopeCandidateSHA256,err=BuildADCaptureScopeCandidate(out)
	if err!=nil{
		out.ScopeCandidateState="scope_candidate_unavailable"
		out.Gates=append(out.Gates,ADCaptureGate{"stable_scope_candidate","blocked",err.Error()})
	}else{
		out.ScopeCandidateState="draft_projection_observed_not_approved"
	}
	out.ObservedUTC=time.Now().UTC()
	return out,nil
}

func sameADObservationHost(a,b ad.Identity) bool {
	return a.Hostname!="" && a.DomainGUID!="" && a.DomainDNS!="" && a.ForestDNS!="" && a.OSBuild!=0 &&
		strings.EqualFold(a.Hostname,b.Hostname) && strings.EqualFold(a.DomainGUID,b.DomainGUID) &&
		strings.EqualFold(a.DomainDNS,b.DomainDNS) && strings.EqualFold(a.ForestDNS,b.ForestDNS) &&
		a.OSBuild==b.OSBuild && a.MachineRole==b.MachineRole && a.OSProductType==b.OSProductType
}

func assembleADCaptureContract(preview ADFilePreview,services ADDirectoryServicesObservation)(ADCaptureContract,error) {
	var out ADCaptureContract
	c:=preview.Boundary.Candidate
	if !sameADObservationHost(c.Host,services.Host) {
		return out,fmt.Errorf("AD writer and service identity observations differ")
	}
	out=ADCaptureContract{
		Schema:"guidon.ad_capture_contract.v1",
		Preview:preview,Services:services,
		Gates:make([]ADCaptureGate,0),
		State:"capture_execution_blocked",AuthorizationState:"not_performed",CaptureState:"not_performed",
	}
	observe:=func(name string,ok bool,reason string){
		state:="observed_partial"
		if !ok{state="blocked"}
		out.Gates=append(out.Gates,ADCaptureGate{name,state,reason})
	}
	observe("writer_scope",c.State=="candidate_only_coverage_unverified" && len(c.Blockers)==0 && len(c.SelectedWriters)>0,
		"Selected writer declarations and configured AD paths are non-atomic observations.")
	observe("live_file_preview",preview.State=="live_file_preview_observed" && len(preview.Issues)==0 && len(preview.Matches)>0,
		"Live file matches are not the authoritative snapshot inventory.")
	observe("directory_services",services.State=="service_requirements_observed_coverage_unverified" && len(services.Blockers)==0 && len(services.Services)>0,
		"Service state and partial DNS settings do not establish recovery coverage.")
	// Mandatory gates remain blocked regardless of a successful discovery.
	// Neither a digest, a clean preview, nor fresh storage constitutes approval.
	out.Gates=append(out.Gates,
		ADCaptureGate{"application_consistency","not_established","Writer status, supported backup semantics and coordinated snapshot execution required."},
		ADCaptureGate{"authoritative_file_coverage","not_established","Snapshot enumeration, exclusions, alternate sources, reparse boundaries and NTFS metadata required."},
		ADCaptureGate{"directory_services_coverage","not_established","Complete DNS settings and zone data, registry/security and supporting service state required."},
		ADCaptureGate{"destination_safety","not_established","Complete source identity, boot/system exclusion, capacity and exclusive ownership required."},
		ADCaptureGate{"protected_recovery_set","not_established","Encrypted storage, independent key custody and verified publication required."},
		ADCaptureGate{"restore_compatibility","not_established","Supported first-DC recovery and independent identity acceptance required."},
		ADCaptureGate{"execution_authorization","not_performed","Distinct signed AD-specific job and verified gMSA worker required."},
	)
	return out,nil
}

// observedADSourceGUIDs conservatively includes configured paths as well as
// selected declaration roots. It never interprets them as complete sources.
func observedADSourceGUIDs(c ADRecoveryScopeCandidate,windowsVolume string)([]string,error) {
	seen:=map[string]bool{}
	add:=func(v string)error{
		g,err:=guidRoot(v)
		if err!=nil || len(v)!=49{return fmt.Errorf("invalid observed source volume")}
		seen[g]=true
		return nil
	}
	if err:=add(windowsVolume);err!=nil{return nil,err}
	for _,v:=range c.ObservedVolumes{if err:=add(v);err!=nil{return nil,err}}
	for _,p:=range c.ConfiguredPaths{
		if p.Path.State=="root_volume_observed"{if err:=add(p.Path.VolumeGUID);err!=nil{return nil,err}}
	}
	out:=make([]string,0,len(seen))
	for g:=range seen{out=append(out,g)}
	sort.Strings(out)
	return out,nil
}

func inspectADDestination(c ADRecoveryScopeCandidate,drive string,minimum uint64)(ADDestinationObservation,error) {
	return inspectADDestinationWithHistory(c,drive,minimum,adClosedHistory{})
}

func inspectADDestinationWithHistory(c ADRecoveryScopeCandidate,drive string,minimum uint64,history adClosedHistory)(ADDestinationObservation,error) {
	var out ADDestinationObservation
	root,err:=driveRoot(drive)
	if err!=nil{return out,err}
	t,err:=inspectVolume(root)
	if err!=nil{return out,err}
	if err:=validateCapacity(t,minimum);err!=nil{return out,err}
	win,err:=windowsDirectory()
	if err!=nil{return out,err}
	_,g,err:=resolveSource(win)
	if err!=nil{return out,err}
	ids,err:=observedADSourceGUIDs(c,g)
	if err!=nil{return out,err}
	sources:=make([]Target,0,len(ids))
	for _,v:=range ids{
		n,err:=singleDisk(v)
		if err!=nil{return out,err}
		sources=append(sources,Target{VolumeGUID:v,DiskNumber:n})
	}
	if err:=checkSeparate(t,sources);err!=nil{return out,err}
	layout,layouts,err:=inspectCaptureLayouts(t,sources)
	if err!=nil{return out,err}
	if err:=history.checkDestination(t.VolumeGUID,layout.DiskID,t.VolumeGUID);err!=nil{return out,err}
	out=ADDestinationObservation{Target:t,Layout:layout,ObservedSourceVolumes:sources,ObservedSourceLayouts:layouts,
		MinimumAvailableBytes:minimum,State:"fresh_destination_observed_full_safety_unverified"}
	return out,nil
}
