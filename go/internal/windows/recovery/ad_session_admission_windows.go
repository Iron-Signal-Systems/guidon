// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// Internal admission and journal hooks for the dedicated one-use worker.
// The caller must hold the shared capture mutex throughout the session.
// No current executable calls these hooks. Coverage, key provisioning
// and destination ACL gates still prevent deployment.
type adSessionAdmission struct {
	worker WorkerIdentity
	lock *captureOwnershipLock
	job,jobSig,approval,approvalSig []byte
	record adReplayRecord
	history adClosedHistory
	evidence ADCaptureSignatureEvidence
	contract ADCaptureContract
	packageTrust adPackageTrust
	volumes []string
	reserved,journaled bool
}

// The WSB provider is used only to exclude physical boot/system disks,
// never to broaden the actual AD snapshot set or capture OS files.
func adCaptureSourceVolumes(contract ADCaptureContract,critical []Target)([]string,error){
	d:=contract.Destination
	if d==nil||len(critical)==0||len(d.ObservedSourceVolumes)==0{return nil,fmt.Errorf("AD source and critical disk observations required")}
	if err:=checkSeparate(d.Target,d.ObservedSourceVolumes);err!=nil{return nil,err}
	if err:=checkSeparate(d.Target,critical);err!=nil{return nil,err}
	c:=contract.Preview.Boundary.Candidate
	seen:=map[string]bool{}
	for _,v:=range c.ObservedVolumes{
		g,err:=guidRoot(v)
		if err!=nil||g!=v||len(v)!=49||seen[v]||v==d.Target.VolumeGUID{return nil,fmt.Errorf("invalid AD source volume")}
		found:=false
		for _,s:=range d.ObservedSourceVolumes{if s.VolumeGUID==v{found=true;break}}
		if !found{return nil,fmt.Errorf("AD source volume absent from destination exclusion evidence")}
		seen[v]=true
	}
	if len(seen)==0||len(seen)>64{return nil,fmt.Errorf("invalid AD snapshot source count")}
	out:=make([]string,0,len(seen))
	for v:=range seen{out=append(out,v)}
	sort.Strings(out)
	return out,nil
}

func openADSessionAdmission(expectedSID string,job,jobSig,approval,approvalSig []byte)(*adSessionAdmission,error){
	worker,err:=ObserveWorkerIdentity(expectedSID)
	if err!=nil{return nil,err}
	lock,err:=acquireSharedCaptureLock(worker.SID)
	if err!=nil{return nil,err}
	return &adSessionAdmission{worker:worker,lock:lock,
		job:append([]byte(nil),job...),jobSig:append([]byte(nil),jobSig...),
		approval:append([]byte(nil),approval...),approvalSig:append([]byte(nil),approvalSig...)},nil
}

func (s *adSessionAdmission)reviewAndReserve(inventory ad.VSSInventory)([]string,error){
	if s==nil||s.lock==nil||!s.lock.owned||s.reserved{return nil,fmt.Errorf("AD capture admission not available")}
	_,err:=inspectADWorkerAdmissionLocked(s.worker,s.job,s.jobSig,s.approval,s.approvalSig,
		func(p ADCaptureJob)(ADCaptureContract,error){
			// This is still the original locked COM requester thread,
			// before any new reservation, PrepareForBackup or snapshot.
			history,err:=inspectADClosedHistory(s.worker.SID)
			if err!=nil{return ADCaptureContract{},&adAdmissionStageError{"reconciled_operation_history",err}}
			s.history=history
			return inspectADSameSessionContractWithHistory(inventory,p,history)
		},
		func(e ADCaptureSignatureEvidence,r adReplayRecord,c ADCaptureContract,count int)(err error){
			stage:="reconciled_operation_history"
			defer func(){if err!=nil{err=&adAdmissionStageError{stage,err}}}()
			if count!=len(s.history.operations){return fmt.Errorf("AD history changed since review")}
			stage="reservation_package_trust"
			packageTrust,err:=loadADPackageTrust(s.worker.SID)
			if err!=nil{return err}
			if packageTrust.ProfileSHA256!=r.ProfileSHA256{return fmt.Errorf("AD package trust profile mismatch")}
			// Probe existing privileges before consuming the operation.
			stage="read_token_privileges"
			if err:=withADReadToken(func()error{return nil});err!=nil{return err}
			stage="critical_volume_provider"
			critical,err:=providerCriticalVolumes()
			if err!=nil{return err}
			stage="source_volume_exclusion"
			volumes,err:=adCaptureSourceVolumes(c,critical)
			if err!=nil{return err}
			// Recheck trust and expiry after the slow critical-volume query.
			stage="reservation_authority_recheck"
			trust,err:=loadADProvisionedTrust(s.worker.SID)
			if err!=nil{return err}
			profile,err:=loadADReviewedProfileDigest(s.worker.SID)
			if err!=nil{return err}
			current,err:=VerifyADCaptureArtifacts(s.job,s.jobSig,s.approval,s.approvalSig,trust,time.Now().UTC())
			if err!=nil{return err}
			if current.JobSHA256!=e.JobSHA256||current.ApprovalSHA256!=e.ApprovalSHA256||profile!=r.ProfileSHA256||trust.JobPin!=packageTrust.JobPin||trust.ApprovalPin!=packageTrust.ApprovalPin{
				return fmt.Errorf("AD admission authority or profile changed")
			}
			stage="destination_identity"
			root,disk,err:=adLocalDestinationIdentity(e.Job)
			if err!=nil{return err}
			if c.Destination==nil||root!=c.Destination.Target.VolumeGUID||disk!=c.Destination.Target.DiskNumber{return fmt.Errorf("AD destination changed since scope observation")}
			stage="destination_custody"
			if err:=verifyADDestinationCustody(root,s.worker.SID);err!=nil{return err}
			// Consume once; any failure after this point is a held operation.
			stage="reservation_record"
			r,err=newADReplayRecord(current,time.Now().UTC())
			if err!=nil{return err}
			stage="durable_replay_claims"
			r.Schema=adReplaySchemaV2
			if err:=reserveADReplayRecordWithHistory(r,s.history);err!=nil{return err}
			s.record=r;s.evidence=current;s.contract=c;s.volumes=volumes;s.packageTrust=packageTrust;s.reserved=true
			return nil
		})
	if err!=nil{return nil,err}
	if !s.reserved{return nil,fmt.Errorf("AD reservation was not created")}
	return append([]string(nil),s.volumes...),nil
}

func (s *adSessionAdmission)journal(ids []ad.ADCopySnapshot)error{
	if s==nil||s.lock==nil||!s.lock.owned||!s.reserved||s.journaled{return fmt.Errorf("AD journal reservation unavailable")}
	j,err:=newADSnapshotJournal(s.record,s.volumes,ids,time.Now().UTC())
	if err!=nil{return err}
	if err:=persistADSnapshotJournalWithHistory(s.record,j,s.history);err!=nil{return err}
	s.journaled=true
	return nil
}

func (s *adSessionAdmission)close()error{
	if s==nil||s.lock==nil{return nil}
	defer func(){s.lock=nil}()
	clear(s.job);clear(s.jobSig);clear(s.approval);clear(s.approvalSig)
	return errors.Join(s.lock.close())
}
