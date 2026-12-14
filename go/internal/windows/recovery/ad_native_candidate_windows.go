// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// Internal engineering candidate execution, not a service entry point.
// Existing signed AD copy authorization is still required. This only
// performs a subset of the operation: no component success flags or
// BackupComplete. Caller must independently approve this candidate-only
// profile, destination ACL/custody and transient producer-key ingress.
// A normal backup is not established by any result of this function.
type ADNativeCandidateResult struct {
	Session ad.ADCopySessionResult
	Publication adLocalPublicationEvidence
	Coverage adCaptureCoverageReport
	State string
	WriterBackupMode string
	FailureStage string `json:"failure_stage,omitempty"`
}

// RunADNativeCandidate is the dedicated candidate-service entry. The
// caller supplies independently authenticated, transient material.
func RunADNativeCandidate(expectedSID string,job,jobSig,approval,approvalSig []byte,private ed25519.PrivateKey,signatureID string,maxBytes,maxObjectBytes uint64)(out ADNativeCandidateResult,err error){
	out.State="candidate_not_established"
	out.FailureStage="worker_identity"
	if _,err:=ObserveWorkerIdentity(expectedSID);err!=nil{return out,err}
	out.FailureStage="candidate_limits"
	if !nonzeroUUID(signatureID,true)||maxBytes==0||maxBytes>adEnvelopeMaxBytes||maxObjectBytes==0||maxObjectBytes>maxBytes{
		return out,fmt.Errorf("invalid candidate limits or signature identity")
	}
	// Check the transient producer key against protected configuration
	// before taking ownership or permanently consuming the operation.
	out.FailureStage="package_trust"
	t,err:=loadADPackageTrust(expectedSID)
	if err!=nil{return out,err}
	out.FailureStage="producer_identity"
	if err:=t.matchProducer(private);err!=nil{return out,err}
	// Verify signatures before choosing native requester semantics. Admission
	// independently re-verifies the exact artifacts before permanent claims.
	out.FailureStage="authority_trust"
	authority,err:=loadADProvisionedTrust(expectedSID)
	if err!=nil{return out,err}
	out.FailureStage="signed_artifacts"
	evidence,err:=VerifyADCaptureArtifacts(job,jobSig,approval,approvalSig,authority,time.Now().UTC())
	if err!=nil{return out,err}
	out.FailureStage="profile_binding"
	if evidence.Job.ProfileSHA256!=t.ProfileSHA256||evidence.Job.WorkerSID!=expectedSID{return out,fmt.Errorf("candidate profile or worker differs from protected trust")}
	run:=ad.RunADCopyCandidateSession
	out.WriterBackupMode="copy"
	if evidence.Job.Operation==adFullCandidateOperation{run=ad.RunADFullWriterCandidateSession;out.WriterBackupMode="full_writer_candidate_only"}
	out.FailureStage="capture_ownership"
	s,err:=openADSessionAdmission(expectedSID,job,jobSig,approval,approvalSig)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,s.close());if err!=nil{out.State="candidate_held"}}()
	var p *adLocalPackage
	var producer *adOperationProducer
	defer func(){
		if producer!=nil{producer.close()}
		if p!=nil{err=errors.Join(err,p.close())}
	}()
	out.FailureStage="vss_session"
	out.Session,err=run(ad.ADCopyCandidateHooks{
		ReviewAndReserve:func(inventory ad.VSSInventory)([]string,error){
			out.FailureStage="review_and_reserve"
			volumes,err:=s.reviewAndReserve(inventory)
			if err!=nil{
				var gate *adAdmissionStageError
				if errors.As(err,&gate){out.FailureStage=gate.stage}
				return nil,err
			}
			if s.evidence.JobSHA256!=evidence.JobSHA256||s.evidence.ApprovalSHA256!=evidence.ApprovalSHA256||s.evidence.Job.Operation!=evidence.Job.Operation{return nil,fmt.Errorf("candidate authorization changed")}
			out.FailureStage="vss_snapshot"
			return volumes,nil
		},
		Journal:func(ids []ad.ADCopySnapshot)error{
			out.FailureStage="snapshot_journal"
			if err:=s.journal(ids);err!=nil{return err}
			out.FailureStage="vss_snapshot"
			return nil
		},
		Capture:func(maps []ad.ADCopySnapshot,docs []ad.ADCopyDocument)error{
			out.FailureStage="package_setup"
			if !s.reserved||!s.journaled||len(maps)==0{return fmt.Errorf("candidate requires reserved and journaled native maps")}
			producer,err=newADOperationProducer(s.packageTrust,s.evidence,private)
			if err!=nil{return err}
			m:=adRecoveryManifest{Schema:adManifestSchema,OperationID:s.record.OperationID,
				JobSHA256:s.record.JobSHA256,ApprovalSHA256:s.record.ApprovalSHA256,
				ProfileSHA256:s.record.ProfileSHA256,ScopeSHA256:s.record.ScopeSHA256,SnapshotSetID:maps[0].SetID}
			p,err=createADLocalPackageWithHistory(s.evidence.Job,m,s.packageTrust.RecipientDER,s.packageTrust.RecipientPin,maxBytes,s.history)
			if err!=nil{return err}
			out.FailureStage="shadow_capture"
			plan,err:=captureADSessionPackage(p.writer,s.contract,maps,docs,maxObjectBytes)
			if err!=nil{
				var stage *adShadowStageError
				if errors.As(err,&stage){out.FailureStage=stage.stage}
				return err
			}
			out.FailureStage="coverage_assessment"
			out.Coverage,err=assessADCapturedComponents(s.contract.Preview.Boundary.Candidate,plan,p.writer.manifest.Entries)
			if err!=nil{return err}
			b,err:=json.Marshal(out.Coverage)
			if err!=nil{return err}
			defer clear(b)
			return p.writer.addMetadata("capture_coverage","capture_coverage",b)
		},
		PersistCandidate:func(document []byte)error{
			out.FailureStage="package_publication"
			if p==nil||producer==nil||len(document)==0||len(document)%2!=0{return fmt.Errorf("candidate requester document unavailable")}
			// Distinct logical name: this XML has no component success flags.
			if err:=p.writer.addMetadata("candidate_requester_xml","candidate_requester_xml",document);err!=nil{return err}
			out.Publication,err=s.finishLocalPackage(p,producer,signatureID,time.Now().UTC())
			return err
		},
	})
	if err!=nil{return out,err}
	if out.Session.Stage!="candidate_package_persisted_backup_complete_not_dispatched"||
		out.Publication.State!="candidate_files_flushed_volume_durability_unverified"{
		return out,fmt.Errorf("candidate completion evidence incomplete")
	}
	out.State="encrypted_capture_candidate_not_recovery_eligible"
	out.FailureStage=""
	return out,nil
}
