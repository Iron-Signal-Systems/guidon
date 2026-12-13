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
}

// RunADNativeCandidate is the dedicated candidate-service entry. The
// caller supplies independently authenticated, transient material.
func RunADNativeCandidate(expectedSID string,job,jobSig,approval,approvalSig []byte,private ed25519.PrivateKey,signatureID string,maxBytes,maxObjectBytes uint64)(out ADNativeCandidateResult,err error){
	out.State="candidate_not_established"
	if _,err:=ObserveWorkerIdentity(expectedSID);err!=nil{return out,err}
	if !nonzeroUUID(signatureID,true)||maxBytes==0||maxBytes>adEnvelopeMaxBytes||maxObjectBytes==0||maxObjectBytes>maxBytes{
		return out,fmt.Errorf("invalid candidate limits or signature identity")
	}
	// Check the transient producer key against protected configuration
	// before taking ownership or permanently consuming the operation.
	t,err:=loadADPackageTrust(expectedSID)
	if err!=nil{return out,err}
	if err:=t.matchProducer(private);err!=nil{return out,err}
	s,err:=openADSessionAdmission(expectedSID,job,jobSig,approval,approvalSig)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,s.close());if err!=nil{out.State="candidate_held"}}()
	var p *adLocalPackage
	var producer *adOperationProducer
	defer func(){
		if producer!=nil{producer.close()}
		if p!=nil{err=errors.Join(err,p.close())}
	}()
	out.Session,err=ad.RunADCopyCandidateSession(ad.ADCopyCandidateHooks{
		ReviewAndReserve:s.reviewAndReserve,
		Journal:s.journal,
		Capture:func(maps []ad.ADCopySnapshot,docs []ad.ADCopyDocument)error{
			if !s.reserved||!s.journaled||len(maps)==0{return fmt.Errorf("candidate requires reserved and journaled native maps")}
			producer,err=newADOperationProducer(s.packageTrust,s.evidence,private)
			if err!=nil{return err}
			m:=adRecoveryManifest{Schema:adManifestSchema,OperationID:s.record.OperationID,
				JobSHA256:s.record.JobSHA256,ApprovalSHA256:s.record.ApprovalSHA256,
				ProfileSHA256:s.record.ProfileSHA256,ScopeSHA256:s.record.ScopeSHA256,SnapshotSetID:maps[0].SetID}
			p,err=createADLocalPackage(s.evidence.Job,m,s.packageTrust.RecipientDER,s.packageTrust.RecipientPin,maxBytes)
			if err!=nil{return err}
			plan,err:=captureADSessionPackage(p.writer,s.contract,maps,docs,maxObjectBytes)
			if err!=nil{return err}
			out.Coverage,err=assessADCapturedComponents(s.contract.Preview.Boundary.Candidate,plan,p.writer.manifest.Entries)
			if err!=nil{return err}
			b,err:=json.Marshal(out.Coverage)
			if err!=nil{return err}
			defer clear(b)
			return p.writer.addMetadata("capture_coverage","capture_coverage",b)
		},
		PersistCandidate:func(document []byte)error{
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
	return out,nil
}
