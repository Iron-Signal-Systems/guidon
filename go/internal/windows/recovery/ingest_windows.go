// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"strings"
	"syscall"
	"time"
)

const capturePolicyRegistry=`SOFTWARE\Iron Signal Systems\Guidon\LocalCapture\Policy`

// PolicyObservation is a verification result, not permission to execute.
type PolicyObservation struct {
	OperationID string `json:"operation_id"`
	PolicySHA256 string `json:"policy_sha256"`
	PlanSHA256 string `json:"plan_sha256"`
	AuthorityPin string `json:"authority_pin"`
	ExpiresAt string `json:"expires_at"`
	VerificationState string `json:"verification_state"`
	AuthorizationState string `json:"authorization_state"`
	CaptureState string `json:"capture_state"`
	State StateObservation `json:"state"`
}

func policyArtifact(k syscall.Handle,name string) ([]byte,error) {
	n,err:=syscall.UTF16PtrFromString(name)
	if err!=nil {return nil,err}
	var kind,size uint32
	if err:=syscall.RegQueryValueEx(k,n,nil,&kind,nil,&size);err!=nil {return nil,err}
	if kind!=syscall.REG_BINARY || size==0 || size>maxPolicyBytes {return nil,fmt.Errorf("invalid policy artifact %s",name)}
	return readRegistryBinary(k,name,size)
}

func loadStagedPolicy(sid string) ([]byte,[]byte,error) {
	k,err:=openProtectedRegistry(capturePolicyRegistry,trustSDDL(sid),syscall.KEY_QUERY_VALUE)
	if err!=nil {return nil,nil,err}
	defer syscall.RegCloseKey(k)
	payload,err:=policyArtifact(k,"Payload")
	if err!=nil {return nil,nil,err}
	signature,err:=policyArtifact(k,"Signature")
	if err!=nil {return nil,nil,err}
	return payload,signature,nil
}

func operationUnused(sid,id string) error {
	if !uuid(id,true) {return fmt.Errorf("invalid operation ID")}
	k,err:=openProtectedRegistry(captureStateRegistry+`\Operations`,stateSDDL(sid),syscall.KEY_ENUMERATE_SUB_KEYS|syscall.KEY_QUERY_VALUE)
	if err!=nil {return err}
	defer syscall.RegCloseKey(k)
	// Enumeration detects even a key whose contents are inaccessible or
	// incomplete. Windows registry names are case insensitive.
	names,err:=stateNames(k,maxStateKeys)
	if err!=nil {return err}
	for _,name:=range names {
		if strings.EqualFold(name,id) {return fmt.Errorf("operation ID already claimed")}
	}
	return nil
}

// InspectStagedCapturePolicy re-observes the environment under the actual
// service identity. The returned observation cannot trigger capture.
func InspectStagedCapturePolicy(expectedSID,drive,volume string,minimum uint64) (CapturePlan,PolicyObservation,error) {
	var plan CapturePlan
	var observation PolicyObservation
	i,err:=ObserveWorkerIdentity(expectedSID)
	if err!=nil {return plan,observation,err}
	trust,err:=loadProvisionedTrust(i.SID)
	if err!=nil {return plan,observation,err}
	payload,signature,err:=loadStagedPolicy(i.SID)
	if err!=nil {return plan,observation,err}
	p,err:=VerifyPinnedProposedPolicy(payload,signature,trust.key,trust.pin,time.Now().UTC())
	if err!=nil {return plan,observation,err}
	if p.WorkerSID!=i.SID || p.DestinationDrive!=drive || p.MinimumAvailableBytes!=minimum {
		return plan,observation,fmt.Errorf("policy differs from configured worker scope")
	}
	if err:=ValidateVolumeRoot(volume);err!=nil {return plan,observation,err}
	want,_:=guidRoot(volume)
	if p.DestinationVolumeGUID!=want {return plan,observation,fmt.Errorf("policy differs from configured destination")}
	plan,err=InspectCapturePlan(drive,minimum)
	if err!=nil {return plan,observation,err}
	f:=PreflightBinding{DomainGUID:plan.Preflight.DomainGUID,VolumeGUID:plan.Preflight.Destination.VolumeGUID,Drive:drive,Minimum:minimum,PlanSHA256:plan.PlanSHA256}
	if err:=matchPreflight(p,plan.Preflight.Host,i.SID,f);err!=nil {return plan,observation,err}
	state,err:=inspectCaptureState(i.SID,plan.Preflight.DestinationLayout.DiskID,trust.pin)
	if err!=nil {return plan,observation,err}
	if state.InconsistentCount!=0 || state.TargetState!="no_local_claim_observed" {
		return plan,observation,fmt.Errorf("capture state held: %s",state.TargetState)
	}
	if err:=operationUnused(i.SID,p.OperationID);err!=nil {return plan,observation,err}
	if err:=p.validate(time.Now().UTC());err!=nil {return plan,observation,err}
	observation=PolicyObservation{p.OperationID,digest(payload),plan.PlanSHA256,trust.pin,p.ExpiresAt,"signature_scope_and_local_state_match","draft_not_approved_for_execution","not_performed",state}
	return plan,observation,nil
}
