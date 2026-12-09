// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/recovery"
)

const planServiceName = "GuidonRecoveryPlanProbe"
const labCaptureServiceName = "GuidonLocalCaptureLab"

type serviceDefinition struct {
	name, display, verb string
}

// One definition supplies the SCM registration, dispatcher, handler and
// event source. The two modes must never share their service identity.
func (p planOptions) serviceDefinition() serviceDefinition {
	if p.capture {return serviceDefinition{labCaptureServiceName,"Guidon Local Capture Lab","service-lab-capture"}}
	return serviceDefinition{planServiceName,"Guidon Recovery Plan Probe","service-plan"}
}

func (p planOptions) serviceName() string {return p.serviceDefinition().name}

type planOptions struct {
	sid, account, drive, volume string
	minimum uint64
	verifyState bool
	verifyPolicy bool
	capture bool
	approval recovery.LabCaptureApproval
}

func parsePlanOptions(args []string,install,capture bool) (planOptions,error) {
	var p planOptions
	p.capture=capture
	f:=flag.NewFlagSet("plan-probe",flag.ContinueOnError)
	f.StringVar(&p.sid,"expected-sid","","expected worker SID")
	if install {f.StringVar(&p.account,"account","","domain gMSA")}
	f.StringVar(&p.drive,"target","","destination drive")
	f.StringVar(&p.volume,"volume-guid","","expected destination volume GUID")
	f.Uint64Var(&p.minimum,"minimum-free-gib",0,"minimum free GiB")
	f.BoolVar(&p.verifyState,"verify-state",false,"inspect provisioned trust and persistent state")
	f.BoolVar(&p.verifyPolicy,"verify-policy",false,"verify staged signed capture policy without executing")
	if capture {
		f.StringVar(&p.approval.OperationID,"approve-operation","","explicit reviewed operation UUIDv7")
		f.StringVar(&p.approval.PolicySHA256,"approve-policy-sha256","","explicit reviewed policy digest")
		f.StringVar(&p.approval.AuthorityPin,"approve-authority-pin","","explicit reviewed authority pin")
	}
	if err:=f.Parse(args);err!=nil {return p,err}
	if capture {
		if p.verifyPolicy || p.verifyState {return p,fmt.Errorf("capture and read-only probe modes are distinct")}
		if err:=recovery.ValidateLabCaptureApproval(p.approval);err!=nil {return p,err}
	}
	if p.verifyPolicy && p.verifyState {return p,fmt.Errorf("verify-policy already includes state verification")}
	if f.NArg()!=0 || p.minimum==0 || p.minimum>(1<<34)-1 || len(p.drive)!=2 ||
		p.drive[0]<'A' || p.drive[0]>'Z' || p.drive[1]!=':' || len(p.volume)!=49 {
		return p,fmt.Errorf("explicit canonical target, volume GUID and minimum required")
	}
	sid,err:=syscall.StringToSid(p.sid)
	if err!=nil {return p,fmt.Errorf("invalid worker SID: %w",err)}
	canonical,err:=sid.String()
	if err!=nil || canonical!=p.sid {return p,fmt.Errorf("noncanonical worker SID")}
	if err:=recovery.ValidateVolumeRoot(p.volume);err!=nil {return p,err}
	if install && (strings.Count(p.account,`\`)!=1 || !strings.HasSuffix(p.account,"$")) {
		return p,fmt.Errorf("qualified gMSA name required")
	}
	return p,nil
}

var (
	planConfig planOptions
	planMainCallback=syscall.NewCallback(planServiceMain)
)

func planServiceMain(argc,argv uintptr) uintptr {
	name,_:=syscall.UTF16PtrFromString(planConfig.serviceName())
	handle,_,_:=serviceAPI.NewProc("RegisterServiceCtrlHandlerExW").Call(uintptr(unsafe.Pointer(name)),probeControlCallback,0)
	runtime.KeepAlive(name)
	if handle==0 {return 0}
	if err:=setProbeStatus(handle,2,0);err!=nil {return 0}
	if err:=setProbeStatus(handle,4,0);err!=nil {_=setProbeStatus(handle,1,2);return 0}
	code:=uint32(0)
	var err error
	if planConfig.capture {err=executeLabCapture()} else {err=executePlanProbe()}
	if err!=nil {
		code=1
		if logErr:=planEvent(1,err.Error());logErr!=nil {code=3}
	}
	_ = setProbeStatus(handle,1,code)
	return 0
}

func executePlanProbe() error {
	started:=time.Now().UTC()
	i,err:=recovery.ObserveWorkerIdentity(planConfig.sid)
	if err!=nil {return fmt.Errorf("identity: %w",err)}
	var p recovery.CapturePlan
	var policy *recovery.PolicyObservation
	if planConfig.verifyPolicy {
		var o recovery.PolicyObservation
		p,o,err=recovery.InspectStagedCapturePolicy(planConfig.sid,planConfig.drive,planConfig.volume,planConfig.minimum<<30)
		policy=&o
	} else {
		p,err=recovery.InspectCapturePlan(planConfig.drive,planConfig.minimum<<30)
	}
	if err!=nil {
		// Only the ordinary plan probe gets extra native diagnostics. Do not
		// expose protected-policy internals or re-run sensitive checks.
		if !planConfig.verifyPolicy && !planConfig.verifyState {
			d:=recovery.DiagnosePlan(planConfig.drive,planConfig.minimum<<30)
			b,encodeErr:=json.Marshal(d)
			if encodeErr==nil {
				if logErr:=planEvent(1,string(b));logErr!=nil {return fmt.Errorf("plan: %w; diagnostic logging: %v",err,logErr)}
			}
		}
		return fmt.Errorf("plan or staged policy: %w",err)
	}
	if !strings.EqualFold(p.Preflight.Destination.VolumeGUID,planConfig.volume) {
		return fmt.Errorf("configured destination volume identity mismatch")
	}
	var state *recovery.StateObservation
	if planConfig.verifyState {
		s,err:=recovery.InspectCaptureState(planConfig.sid,p.Preflight.DestinationLayout.DiskID)
		if err!=nil {return fmt.Errorf("state: %w",err)}
		if s.InconsistentCount!=0 {return fmt.Errorf("persistent state inconsistent: %d holds",s.InconsistentCount)}
		state=&s
	}
	// Report bounded evidence without publishing directory object names or paths.
	summary:=struct {
		StartedUTC time.Time `json:"started_utc"`
		ObservedUTC time.Time `json:"observed_utc"`
		ProcessID int `json:"process_id"`
		Identity recovery.WorkerIdentity `json:"identity"`
		Destination recovery.Target `json:"destination"`
		Required []recovery.RequiredVolume `json:"required_volumes"`
		ProviderState string `json:"provider_state"`
		CaptureState string `json:"capture_state"`
		PlanSHA256 string `json:"plan_sha256"`
		State *recovery.StateObservation `json:"state,omitempty"`
		Policy *recovery.PolicyObservation `json:"policy,omitempty"`
	}{started,p.ObservedUTC,os.Getpid(),i,p.Preflight.Destination,p.RequiredVolumes,p.ProviderState,p.CaptureState,p.PlanSHA256,state,policy}
	b,err:=json.Marshal(summary)
	if err!=nil {return err}
	return planEvent(4,string(b))
}

func planEvent(kind uintptr,message string) error {
	if len(message)>24000 {return fmt.Errorf("plan event exceeds bounded message size")}
	name,_:=syscall.UTF16PtrFromString(planConfig.serviceName())
	handle,_,e:=serviceAPI.NewProc("RegisterEventSourceW").Call(0,uintptr(unsafe.Pointer(name)))
	runtime.KeepAlive(name)
	if handle==0 {return fmt.Errorf("RegisterEventSourceW: %w",e)}
	defer serviceAPI.NewProc("DeregisterEventSource").Call(handle)
	msg,err:=syscall.UTF16PtrFromString(message)
	if err!=nil {return err}
	values:=[1]*uint16{msg}
	rc,_,e:=serviceAPI.NewProc("ReportEventW").Call(handle,kind,0,1,0,1,0,uintptr(unsafe.Pointer(&values[0])),0)
	runtime.KeepAlive(values)
	runtime.KeepAlive(msg)
	if rc==0 {return fmt.Errorf("ReportEventW: %w",e)}
	return nil
}

func runPlanService(p planOptions) error {
	for _,n:=range []string{"StartServiceCtrlDispatcherW","RegisterServiceCtrlHandlerExW","SetServiceStatus","RegisterEventSourceW","DeregisterEventSource","ReportEventW"} {
		if err:=serviceAPI.NewProc(n).Find();err!=nil {return err}
	}
	planConfig=p
	name,err:=syscall.UTF16PtrFromString(p.serviceName())
	if err!=nil {return err}
	table:=[2]serviceTableEntry{{Name:name,Main:planMainCallback},{}}
	rc,_,e:=serviceAPI.NewProc("StartServiceCtrlDispatcherW").Call(uintptr(unsafe.Pointer(&table[0])))
	runtime.KeepAlive(table)
	if rc==0 {return fmt.Errorf("StartServiceCtrlDispatcherW: %w",e)}
	return nil
}

// installPlanService is a lab installer for one fixed service and typed plan.
// It performs no privilege assignment, account creation, start or overwrite.
func installPlanService(p planOptions) error {
	sid,_,_,err:=syscall.LookupSID("",p.account)
	if err!=nil {return fmt.Errorf("LookupAccountName: %w",err)}
	s,err:=sid.String()
	if err!=nil || s!=p.sid {return fmt.Errorf("account does not match expected SID")}
	sam,err:=ad.VerifyGroupManagedAccount(p.sid)
	if err!=nil {return err}
	parts:=strings.Split(p.account,`\`)
	if !strings.EqualFold(parts[1],sam) {return fmt.Errorf("account name does not match directory gMSA")}
	exe,err:=os.Executable()
	if err!=nil {return err}
	root:=os.Getenv("ProgramFiles")
	if !filepath.IsAbs(root) {return fmt.Errorf("ProgramFiles location unavailable")}
	expected:=filepath.Join(root,"Guidon","Probe","guidon-recovery-worker.exe")
	if !strings.EqualFold(filepath.Clean(exe),expected) {return fmt.Errorf("install must run from %s",expected)}
	// The operator must independently establish protected ACLs. Refuse
	// symlink/junction redirection on the staged executable and parents.
	for path:=expected;;path=filepath.Dir(path) {
		ptr,err:=syscall.UTF16PtrFromString(path)
		if err!=nil {return err}
		attr,err:=syscall.GetFileAttributes(ptr)
		if err!=nil {return err}
		if attr&syscall.FILE_ATTRIBUTE_REPARSE_POINT!=0 {return fmt.Errorf("reparse point in service executable path")}
		if filepath.Dir(path)==path {break}
	}
	definition:=p.serviceDefinition()
	args:=[]string{exe,definition.verb,"-expected-sid",p.sid,"-target",p.drive,"-volume-guid",p.volume,"-minimum-free-gib",strconv.FormatUint(p.minimum,10)}
	if p.verifyState {args=append(args,"-verify-state")}
	if p.verifyPolicy {args=append(args,"-verify-policy")}
	if p.capture {args=append(args,"-approve-operation",p.approval.OperationID,"-approve-policy-sha256",p.approval.PolicySHA256,"-approve-authority-pin",p.approval.AuthorityPin)}
	for i:=range args {args[i]=syscall.EscapeArg(args[i])}
	binary,err:=syscall.UTF16PtrFromString(strings.Join(args," "))
	if err!=nil {return err}
	name,_:=syscall.UTF16PtrFromString(definition.name)
	display,_:=syscall.UTF16PtrFromString(definition.display)
	account,err:=syscall.UTF16PtrFromString(p.account)
	if err!=nil {return err}
	for _,n:=range []string{"OpenSCManagerW","CreateServiceW","CloseServiceHandle"} {
		if err:=serviceAPI.NewProc(n).Find();err!=nil {return err}
	}
	closeHandle:=serviceAPI.NewProc("CloseServiceHandle")
	manager,_,e:=serviceAPI.NewProc("OpenSCManagerW").Call(0,0,3)
	if manager==0 {return fmt.Errorf("OpenSCManagerW: %w",e)}
	defer closeHandle.Call(manager)
	service,_,e:=serviceAPI.NewProc("CreateServiceW").Call(manager,uintptr(unsafe.Pointer(name)),uintptr(unsafe.Pointer(display)),4,0x10,3,1,uintptr(unsafe.Pointer(binary)),0,0,0,uintptr(unsafe.Pointer(account)),0)
	runtime.KeepAlive(name)
	runtime.KeepAlive(display)
	runtime.KeepAlive(binary)
	runtime.KeepAlive(account)
	if service==0 {return fmt.Errorf("CreateServiceW %s: %w",definition.name,e)}
	rc,_,e:=closeHandle.Call(service)
	if rc==0 {return fmt.Errorf("service registered but CloseServiceHandle failed: %w",e)}
	return nil
}

type captureEventWriter struct{}
func (captureEventWriter) Write(b []byte) (int,error) {
	if len(b)>4096 || !json.Valid(b) {return 0,fmt.Errorf("invalid bounded capture progress")}
	if err:=planEvent(4,string(b));err!=nil {return 0,err}
	return len(b),nil
}

func executeLabCapture() error {
	p:=planConfig
	// The same staged policy is checked again within RunApprovedLabCapture,
	// before permanent claims and before launching any native process.
	r,err:=recovery.RunApprovedLabCapture(p.sid,p.drive,p.volume,p.minimum<<30,p.approval,captureEventWriter{})
	out:=struct {
		OperationID string `json:"operation_id"`
		Result any `json:"result"`
		Error string `json:"error,omitempty"`
	}{OperationID:p.approval.OperationID,Result:r}
	if err!=nil {out.Error=err.Error();if len(out.Error)>4096 {out.Error=out.Error[:4096]}}
	raw,e:=json.Marshal(out)
	if e!=nil {return e}
	kind:=uintptr(4)
	if err!=nil {kind=1}
	if e:=planEvent(kind,string(raw));e!=nil {return fmt.Errorf("capture result event: %v; capture error: %v",e,err)}
	return err
}
