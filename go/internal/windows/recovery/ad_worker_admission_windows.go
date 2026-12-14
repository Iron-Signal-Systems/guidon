// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"
)

// ADWorkerAdmissionObservation reports read-only checks. No claim, job
// persistence, privilege change, snapshot, or capture authority is created.
type ADWorkerAdmissionObservation struct {
	OperationID string `json:"operation_id"`
	JobSHA256 string `json:"job_sha256"`
	ApprovalSHA256 string `json:"approval_sha256"`
	ScopeSHA256 string `json:"scope_sha256"`
	WorkerSID string `json:"worker_sid"`
	DestinationDiskID string `json:"destination_disk_id"`
	JobAuthorityPin string `json:"job_authority_pin"`
	ApprovalAuthorityPin string `json:"approval_authority_pin"`
	ADClaimedOperations int `json:"ad_claimed_operations"`
	LegacyState string `json:"legacy_state"`
	NativeBackupState string `json:"native_backup_state"`
	ObservedUTC time.Time `json:"observed_utc"`
	VerificationState string `json:"verification_state"`
	AuthorizationState string `json:"authorization_state"`
	OwnershipState string `json:"ownership_state"`
	CaptureState string `json:"capture_state"`
}

// checkADReplayUnused refuses even case-variant registry names. A complete
// and reconciled state is required before absence can be reported.
func checkADReplayUnused(r adReplayRecord,records map[adReplayKey][]byte)(int,error){
	n,err:=reconcileADReplayClaims(records,r.WorkerSID)
	if err!=nil{return n,err}
	for existing:=range records{
		for _,want:=range r.keys(){
			if existing.Parent==want.Parent && strings.EqualFold(existing.Name,want.Name){
				return n,fmt.Errorf("AD capture %s already claimed",want.Parent)
			}
		}
	}
	return n,nil
}

func inspectADReplayUnused(r adReplayRecord)(n int,err error){
	parents,err:=openADReplayParents(r.WorkerSID,syscall.KEY_ENUMERATE_SUB_KEYS|syscall.KEY_QUERY_VALUE)
	if err!=nil{return 0,err}
	defer func(){err=errors.Join(err,closeADReplayParents(parents))}()
	records,err:=readADReplayParents(parents)
	if err!=nil{return 0,err}
	return checkADReplayUnused(r,records)
}

// The profile digest is independently installed in the same protected
// AD trust registry. A matching digest is not proof of approved contents.
func loadADReviewedProfileDigest(sid string)(out string,err error){
	k,err:=openProtectedRegistry(adCaptureTrustRegistry,trustSDDL(sid),syscall.KEY_QUERY_VALUE)
	if err!=nil{return "",err}
	defer func(){err=errors.Join(err,syscall.RegCloseKey(k))}()
	b,err:=readRegistryBinary(k,"ReviewedProfileSHA256",71)
	if err!=nil{return "",err}
	if !validDigest(string(b)){return "",fmt.Errorf("invalid installed AD profile digest")}
	return string(b),nil
}

func validateADOwnershipObservation(legacy StateObservation,native BackupOwnershipObservation)error{
	if legacy.InconsistentCount!=0||legacy.TargetState!="no_local_claim_observed"{
		return fmt.Errorf("legacy capture destination held: %s",legacy.TargetState)
	}
	if native.State!="no_active_job_or_policy_observed"{
		return fmt.Errorf("native Windows backup ownership held: %s",native.State)
	}
	return nil
}

// inspectADWorkerAdmission is the internal worker-side read-only path.
// Artifacts are supplied in memory by a future authenticated ingress; they
// are not accepted from the CLI or staged as plaintext registry values.
// Require both profile namespaces to be provisioned and readable. An absent
// legacy namespace is not interpreted as an unused disk. This restriction is
// deliberate for the lab coexistence profile; standalone installation
// provisioning still needs a defined empty legacy-state policy.
// No caller may use this observation as permission to execute.
func inspectADWorkerAdmission(expectedSID string,job,jobSig,approval,approvalSig []byte)(out ADWorkerAdmissionObservation,err error){
	worker,err:=ObserveWorkerIdentity(expectedSID)
	if err!=nil{return out,err}
	ownershipLock,err:=acquireSharedCaptureLock(worker.SID)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,ownershipLock.close())}()
	return inspectADWorkerAdmissionLocked(worker,job,jobSig,approval,approvalSig,func(p ADCaptureJob)(ADCaptureContract,error){return InspectADCaptureContract(p.DestinationDrive,p.MinimumAvailableBytes)},nil)
}

// Caller retains the shared ownership lock until the entire native session
// ends. The optional reservation callback is internal and receives the
// freshly verified evidence and exact same-session contract.
// Fixed stage names are safe to publish; the underlying error remains internal.
type adAdmissionStageError struct { stage string; cause error }
func (e *adAdmissionStageError) Error() string { return e.stage+": "+e.cause.Error() }
func (e *adAdmissionStageError) Unwrap() error { return e.cause }

func inspectADWorkerAdmissionLocked(worker WorkerIdentity,job,jobSig,approval,approvalSig []byte,inspect func(ADCaptureJob)(ADCaptureContract,error),reserve func(ADCaptureSignatureEvidence,adReplayRecord,ADCaptureContract,int)error)(out ADWorkerAdmissionObservation,err error){
	stage:="scope_observer"
	defer func(){if err!=nil{var existing *adAdmissionStageError;if !errors.As(err,&existing){err=&adAdmissionStageError{stage,err}}}}()
	out.AuthorizationState="not_established"
	out.OwnershipState="not_established"
	out.CaptureState="not_performed"
	out.VerificationState="not_established"
	if inspect==nil{return out,fmt.Errorf("AD scope observer required")}
	stage="ad_authority_trust"
	trust,err:=loadADProvisionedTrust(worker.SID)
	if err!=nil{return out,err}
	stage="ad_profile_trust"
	profile,err:=loadADReviewedProfileDigest(worker.SID)
	if err!=nil{return out,err}
	stage="ad_signed_artifacts"
	e,err:=VerifyADCaptureArtifacts(job,jobSig,approval,approvalSig,trust,time.Now().UTC())
	if err!=nil{return out,err}
	p:=e.Job
	if p.WorkerSID!=worker.SID||p.ProfileSHA256!=profile{return out,fmt.Errorf("AD request differs from installed worker or profile")}
	stage="same_session_contract"
	contract,err:=inspect(p)
	if err!=nil{return out,err}
	stage="signed_scope_binding"
	if err:=matchADCaptureScopeCandidate(p,contract,worker,profile);err!=nil{return out,err}
	// Refuse actual scope and service blockers separately from the stable
	// digest. Other preview/coverage gates remain unresolved by design.
	stage="live_writer_service_blockers"
	if len(contract.Preview.Boundary.Candidate.Blockers)!=0||len(contract.Services.Blockers)!=0{
		return out,fmt.Errorf("live AD writer or service blockers present")
	}
	stage="legacy_capture_trust"
	legacyTrust,err:=loadProvisionedTrust(worker.SID)
	if err!=nil{return out,err}
	stage="legacy_capture_state"
	legacy,err:=inspectCaptureState(worker.SID,p.DestinationDiskID,legacyTrust.pin)
	if err!=nil{return out,err}
	stage="legacy_operation_unused"
	if err:=operationUnused(worker.SID,p.OperationID);err!=nil{return out,err}
	stage="native_backup_ownership_query"
	native,err:=InspectBackupOwnership()
	if err!=nil{return out,err}
	stage="backup_ownership_conflict"
	if err:=validateADOwnershipObservation(legacy,native);err!=nil{return out,err}
	// Recheck exact bytes, trust pins and time after slow discovery.
	// This does not exclude concurrent changes after the observation.
	stage="authority_recheck"
	currentTrust,err:=loadADProvisionedTrust(worker.SID)
	if err!=nil{return out,err}
	currentProfile,err:=loadADReviewedProfileDigest(worker.SID)
	if err!=nil{return out,err}
	if currentTrust.JobPin!=trust.JobPin||currentTrust.ApprovalPin!=trust.ApprovalPin||currentProfile!=profile{
		return out,fmt.Errorf("AD trust or profile changed during observation")
	}
	e,err=VerifyADCaptureArtifacts(job,jobSig,approval,approvalSig,currentTrust,time.Now().UTC())
	if err!=nil{return out,err}
	stage="replay_record"
	record,err:=newADReplayRecord(e,time.Now().UTC())
	if err!=nil{return out,err}
	// Only native reservation uses v2. The read-only legacy admission
	// probe retains its conservative first-operation behavior.
	if reserve!=nil{record.Schema=adReplaySchemaV2}
	stage="replay_unused"
	count,err:=inspectADReplayUnused(record)
	if err!=nil{return out,err}
	// An approval can expire during registry enumeration.
	stage="pre_reservation_expiry"
	if _,err:=VerifyADCaptureArtifacts(job,jobSig,approval,approvalSig,currentTrust,time.Now().UTC());err!=nil{return out,err}
	stage="reservation_callback"
	if reserve!=nil{if err:=reserve(e,record,contract,count);err!=nil{return out,err}}
	out.OperationID=p.OperationID
	out.JobSHA256=e.JobSHA256
	out.ApprovalSHA256=e.ApprovalSHA256
	out.ScopeSHA256=p.ScopeSHA256
	out.WorkerSID=worker.SID
	out.DestinationDiskID=p.DestinationDiskID
	out.JobAuthorityPin=trust.JobPin
	out.ApprovalAuthorityPin=trust.ApprovalPin
	out.ADClaimedOperations=count
	out.LegacyState=legacy.TargetState
	out.NativeBackupState=native.State
	out.VerificationState="signature_scope_and_claim_checks_observed"
	out.OwnershipState="no_conflict_observed_not_exclusive"
	out.ObservedUTC=time.Now().UTC()
	return out,nil
}
