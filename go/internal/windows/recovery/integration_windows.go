// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"syscall"
	"io"
	"time"
)

// RunApprovedLabCapture is the controlled local lab capture entry point.
// The service installer/start is an explicit local administrator approval,
// not production Recovery Authority or central Job authorization.
func RunApprovedLabCapture(sid,drive,volume string,minimum uint64,approval LabCaptureApproval,output io.Writer) (r nativeCaptureResult,err error) {
	r=nativeCaptureResult{ExitCode:-1,State:"not_started"}
	if output==nil {return r,fmt.Errorf("output required")}
	if err:=approval.validate();err!=nil {return r,err}
	if _,err:=ObserveWorkerIdentity(sid);err!=nil{return r,err}
	ownershipLock,err:=acquireSharedCaptureLock(sid)
	if err!=nil{return r,err}
	defer func(){err=errors.Join(err,ownershipLock.close())}()
	plan,obs,err:=InspectStagedCapturePolicy(sid,drive,volume,minimum)
	if err!=nil {return r,err}
	if err:=approval.matchValues(obs.OperationID,obs.PolicySHA256,obs.AuthorityPin);err!=nil {return r,err}
	// Re-read the protected artifacts and require the same independently
	// verified policy digest and authority pin as the earlier observation.
	trust,err:=loadProvisionedTrust(sid)
	if err!=nil {return r,err}
	payload,signature,err:=loadStagedPolicy(sid)
	if err!=nil {return r,err}
	if digest(payload)!=obs.PolicySHA256 || trust.pin!=obs.AuthorityPin {return r,fmt.Errorf("policy or authority changed")}
	p,err:=VerifyPinnedProposedPolicy(payload,signature,trust.key,trust.pin,time.Now().UTC())
	if err!=nil {return r,err}
	if p.OperationID!=obs.OperationID {return r,fmt.Errorf("operation changed")}
	ownership,err:=InspectBackupOwnership()
	if err!=nil {return r,err}
	if ownership.State!="no_active_job_or_policy_observed" {return r,fmt.Errorf("native backup ownership: %s",ownership.State)}
	if err:=inspectLegacyADConflict(sid,p.OperationID,plan.Preflight.DestinationLayout.DiskID);err!=nil{return r,err}
	res,err:=reserveLocalCapture(p,obs.PolicySHA256,plan.Preflight.DestinationLayout.DiskID,time.Now().UTC())
	if err!=nil {return r,err}
	defer func(){if closeErr:=res.close();closeErr!=nil && err==nil {err=closeErr;r.State="held_state_close_failed"}}()
	// Fresh scope check after custody is acquired. Never re-run the
	// unused-state check on our own claim or release it on failure.
	fresh,err:=InspectCapturePlan(drive,minimum)
	if err!=nil {return r,err}
	f:=PreflightBinding{DomainGUID:fresh.Preflight.DomainGUID,VolumeGUID:fresh.Preflight.Destination.VolumeGUID,Drive:drive,Minimum:minimum,PlanSHA256:fresh.PlanSHA256}
	if err:=matchPreflight(p,fresh.Preflight.Host,sid,f);err!=nil {return r,err}
	ownership,err=InspectBackupOwnership()
	if err!=nil {return r,err}
	if ownership.State!="no_active_job_or_policy_observed" {return r,fmt.Errorf("native backup ownership: %s",ownership.State)}
	if err:=p.validate(time.Now().UTC());err!=nil {return r,err}
	r,err=runNativeCapture(fresh,res,output)
	if err!=nil {return r,err}
	catalog,err:=InspectLocalCatalog(drive,volume)
	if err!=nil {return r,fmt.Errorf("catalog observation: %w",err)}
	evidence,err:=verifyCatalog(res.record,fresh.RequiredVolumes,r,catalog)
	if err!=nil {return r,err}
	raw,err:=json.Marshal(evidence)
	if err!=nil {return r,err}
	k,err:=createStateKey(res.operation,"catalog_evidence",raw)
	if err!=nil {return r,err}
	if err:=syscall.RegCloseKey(k);err!=nil {return r,err}
	// Lifecycle remains exit-zero/catalog-unverified until reconciliation
	// supports reading this additional evidence and independent integrity.
	r.State=evidence.State
	r.Catalog=&evidence
	return r,nil
}
