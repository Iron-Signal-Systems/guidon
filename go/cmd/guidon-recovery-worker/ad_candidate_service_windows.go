// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"encoding/json"
	"encoding/binary"
	"io"
	"path/filepath"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/recovery"
)

const adCandidateServiceName="GuidonADCaptureCandidate"
const adCandidatePipe=`\\.\pipe\IronSignalSystems.Guidon.ADCaptureCandidate.v1`
var adCandidateSID string
var adCandidateMax,adCandidateObjectMax uint64
var adScopeOnly bool
var adScopeTarget string
var adScopeMinimum uint64
var adCandidateMainCallback=syscall.NewCallback(adCandidateMain)
var adPipeAPI=syscall.NewLazyDLL("kernel32.dll")

func runADCandidateService(args []string)error{
	f:=flag.NewFlagSet("service-ad-candidate",flag.ContinueOnError)
	sid:=f.String("expected-sid","","exact gMSA SID")
	max:=f.Uint64("max-gib",0,"explicit data byte budget in GiB")
	object:=f.Uint64("max-object-gib",0,"explicit per-object budget in GiB")
	scopeOnly:=f.Bool("inspect-scope-only",false,"metadata-only inspection, no capture or admission")
	scopeTarget:=f.String("scope-target","","explicit scope observation destination drive")
	scopeMinimum:=f.Uint64("scope-minimum-gib",0,"explicit scope observation minimum GiB")
	if err:=f.Parse(args);err!=nil{return err}
	if f.NArg()!=0||*sid==""||*max==0||*max>1024||*object==0||*object>*max{return fmt.Errorf("explicit AD candidate service identity and budgets required")}
	if *scopeOnly {
		if *scopeTarget==""||*scopeMinimum==0||*scopeMinimum>1<<34-1{return fmt.Errorf("explicit scope destination and minimum required")}
	}else if *scopeTarget!=""||*scopeMinimum!=0{return fmt.Errorf("scope arguments require metadata-only mode")}
	adScopeOnly,adScopeTarget,adScopeMinimum=*scopeOnly,*scopeTarget,*scopeMinimum<<30
	s,err:=syscall.StringToSid(*sid)
	if err!=nil{return err}
	canonical,err:=s.String()
	if err!=nil||canonical!=*sid{return fmt.Errorf("canonical gMSA SID required")}
	adCandidateSID,adCandidateMax,adCandidateObjectMax=*sid,*max<<30,*object<<30
	name,_:=syscall.UTF16PtrFromString(adCandidateServiceName)
	table:=[2]serviceTableEntry{{Name:name,Main:adCandidateMainCallback},{}}
	rc,_,e:=serviceAPI.NewProc("StartServiceCtrlDispatcherW").Call(uintptr(unsafe.Pointer(&table[0])))
	runtime.KeepAlive(table)
	if rc==0{return fmt.Errorf("AD candidate service dispatcher: %w",e)}
	return nil
}

func adCandidateMain(argc,argv uintptr)uintptr{
	name,_:=syscall.UTF16PtrFromString(adCandidateServiceName)
	status,_,_:=serviceAPI.NewProc("RegisterServiceCtrlHandlerExW").Call(uintptr(unsafe.Pointer(name)),probeControlCallback,0)
	runtime.KeepAlive(name)
	if status==0{return 0}
	if err:=setProbeStatus(status,2,0);err!=nil{return 0}
	if err:=setProbeStatus(status,4,0);err!=nil{_=setProbeStatus(status,1,2);return 0}
	var err error
	if adScopeOnly{err=executeADScopeOnly()}else{err=executeADCandidate()}
	code:=uint32(0)
	if err!=nil{
		code=1
		// Do not log input bytes, native source paths or key material.
		// Stage evidence is logged separately. Error details require a
		// reviewed diagnostic path, not unrestricted Event Log output.
		_ = adCandidateEvent(1,"AD_CANDIDATE_FAILED_OR_HELD")
	}
	_=setProbeStatus(status,1,code)
	return 0
}

func adCandidateEvent(kind uintptr,message string)error{
	if len(message)>24000{return fmt.Errorf("AD candidate event exceeds limit")}
	name,_:=syscall.UTF16PtrFromString(adCandidateServiceName)
	handle,_,e:=serviceAPI.NewProc("RegisterEventSourceW").Call(0,uintptr(unsafe.Pointer(name)))
	runtime.KeepAlive(name)
	if handle==0{return fmt.Errorf("AD event source: %w",e)}
	defer serviceAPI.NewProc("DeregisterEventSource").Call(handle)
	msg,err:=syscall.UTF16PtrFromString(message)
	if err!=nil{return err}
	values:=[1]*uint16{msg}
	rc,_,e:=serviceAPI.NewProc("ReportEventW").Call(handle,kind,0,1,0,1,0,uintptr(unsafe.Pointer(&values[0])),0)
	runtime.KeepAlive(values)
	runtime.KeepAlive(msg)
	if rc==0{return fmt.Errorf("AD candidate event: %w",e)}
	return nil
}

// The single server instance accepts a local administrator or SYSTEM
// via the native pipe DACL. The worker creates the object as its own
// identity. Remote clients are rejected by PIPE_REJECT_REMOTE_CLIENTS.
// Nonblocking connect/read loops have a fixed admission deadline.
func receiveADCandidate() (out []byte,err error){
	if _,err:=recovery.ObserveWorkerIdentity(adCandidateSID);err!=nil{return nil,err}
	sddl:="O:"+adCandidateSID+"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;"+adCandidateSID+")"
	s,err:=syscall.UTF16PtrFromString(sddl)
	if err!=nil{return nil,err}
	var sd uintptr
	rc,_,e:=serviceAPI.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW").Call(uintptr(unsafe.Pointer(s)),1,uintptr(unsafe.Pointer(&sd)),0)
	runtime.KeepAlive(s)
	if rc==0||sd==0{return nil,fmt.Errorf("AD ingress security descriptor: %w",e)}
	defer adPipeAPI.NewProc("LocalFree").Call(sd)
	type attributes struct{Length uint32;Descriptor uintptr;Inherit uint32}
	sa:=attributes{Descriptor:sd}
	sa.Length=uint32(unsafe.Sizeof(sa))
	n,_:=syscall.UTF16PtrFromString(adCandidatePipe)
	// INBOUND | FIRST_PIPE_INSTANCE; message/read-message/nowait/reject-remote.
	h,_,e:=adPipeAPI.NewProc("CreateNamedPipeW").Call(uintptr(unsafe.Pointer(n)),0x00080001,0x0f,1,0,adIngressMax,0,uintptr(unsafe.Pointer(&sa)))
	runtime.KeepAlive(n);runtime.KeepAlive(&sa)
	if h==uintptr(syscall.InvalidHandle){return nil,fmt.Errorf("AD ingress create pipe: %w",e)}
	defer func(){err=errors.Join(err,syscall.CloseHandle(syscall.Handle(h)));if err!=nil{clear(out);out=nil}}()
	deadline:=time.Now().Add(2*time.Minute)
	for{
		rc,_,e:=adPipeAPI.NewProc("ConnectNamedPipe").Call(h,0)
		if rc!=0||e==syscall.Errno(535){break} // ERROR_PIPE_CONNECTED
		if e!=syscall.Errno(536){return nil,fmt.Errorf("AD ingress connect: %w",e)}
		if !time.Now().Before(deadline){return nil,fmt.Errorf("AD ingress connection timed out")}
		time.Sleep(50*time.Millisecond)
	}
	b:=make([]byte,adIngressMax)
	defer clear(b)
	for{
		var count uint32
		e:=syscall.ReadFile(syscall.Handle(h),b,&count,nil)
		if e==nil{
			if count==0||count>uint32(len(b)){return nil,fmt.Errorf("invalid AD ingress message")}
			return append([]byte(nil),b[:count]...),nil
		}
		if e!=syscall.Errno(232){return nil,fmt.Errorf("AD ingress read: %w",e)}
		if !time.Now().Before(deadline){return nil,fmt.Errorf("AD ingress message timed out")}
		time.Sleep(50*time.Millisecond)
	}
}

// Report only a fixed stage identifier and an optional native numeric error.
// Never serialize arbitrary error text, input bytes, or private material.
func adCandidateStageError(stage string,err error)error{
	var native syscall.Errno
	message:="AD_CANDIDATE_STAGE_FAILED stage="+stage
	if errors.As(err,&native){message+=fmt.Sprintf(" win32=%d",uint32(native))}
	return errors.Join(err,adCandidateEvent(1,message))
}

func executeADScopeOnly()error{
	out,err:=recovery.InspectADWorkerFullScope(adCandidateSID,adScopeTarget,adScopeMinimum)
	if err!=nil{return adCandidateStageError("scope_only",err)}
	b,err:=json.Marshal(out)
	if err!=nil{return adCandidateStageError("scope_only_encode",err)}
	return adCandidateEvent(4,string(b))
}

func executeADCandidate()error{
	b,err:=receiveADCandidate()
	if err!=nil{return adCandidateStageError("pipe_receive",err)}
	defer clear(b)
	req,err:=decodeADIngress(b)
	if err!=nil{return adCandidateStageError("frame_decode",err)}
	defer req.close()
	out,err:=recovery.RunADNativeCandidate(adCandidateSID,req.job,req.jobSig,req.approval,req.approvalSig,req.private,req.signatureID,adCandidateMax,adCandidateObjectMax)
	// Only bounded state, counts and digests, not underlying native error
	// text or source objects, are included in the normal event.
	raw,e:=json.Marshal(out)
	if e!=nil{return adCandidateStageError("result_encode",errors.Join(err,e))}
	kind:=uintptr(4)
	if err!=nil{kind=1}
	if e:=adCandidateEvent(kind,string(raw));e!=nil{return adCandidateStageError("result_event",errors.Join(err,e))}
	if err!=nil{return adCandidateStageError("native_candidate",err)}
	return nil
}

// Confirm the pipe server PID belongs to the fixed SCM service and the
// process token has the expected gMSA SID before transmitting secrets.
func verifyADIngressServer(pipe syscall.Handle,expectedSID string)error{
	var pid uint32
	rc,_,e:=adPipeAPI.NewProc("GetNamedPipeServerProcessId").Call(uintptr(pipe),uintptr(unsafe.Pointer(&pid)))
	if rc==0||pid==0{return fmt.Errorf("AD ingress server PID: %w",e)}
	manager,_,e:=serviceAPI.NewProc("OpenSCManagerW").Call(0,0,1)
	if manager==0{return fmt.Errorf("AD ingress SCM: %w",e)}
	defer serviceAPI.NewProc("CloseServiceHandle").Call(manager)
	name,_:=syscall.UTF16PtrFromString(adCandidateServiceName)
	svc,_,e:=serviceAPI.NewProc("OpenServiceW").Call(manager,uintptr(unsafe.Pointer(name)),4)
	runtime.KeepAlive(name)
	if svc==0{return fmt.Errorf("AD ingress service query: %w",e)}
	defer serviceAPI.NewProc("CloseServiceHandle").Call(svc)
	type processStatus struct{serviceStatus;PID,Flags uint32}
	var state processStatus
	var needed uint32
	rc,_,e=serviceAPI.NewProc("QueryServiceStatusEx").Call(svc,0,uintptr(unsafe.Pointer(&state)),unsafe.Sizeof(state),uintptr(unsafe.Pointer(&needed)))
	if rc==0||state.CurrentState!=4||state.PID!=pid||state.ServiceType!=0x10{return fmt.Errorf("AD ingress server does not match running service")}
	process,err:=syscall.OpenProcess(0x1000,false,pid)
	if err!=nil{return err}
	defer syscall.CloseHandle(process)
	var token syscall.Token
	if err:=syscall.OpenProcessToken(process,syscall.TOKEN_QUERY,&token);err!=nil{return err}
	defer token.Close()
	user,err:=token.GetTokenUser()
	if err!=nil{return err}
	sid,err:=user.User.Sid.String()
	if err!=nil||sid!=expectedSID{return fmt.Errorf("AD ingress server token identity mismatch")}
	return nil
}

// Binary frame comes from an authenticated administrator's stdin.
// Do not pass private material in command arguments or log it.
func submitADCandidate(args []string)error{
	f:=flag.NewFlagSet("submit-ad-candidate",flag.ContinueOnError)
	sid:=f.String("expected-sid","","exact service gMSA SID")
	jobDir:=f.String("job-directory","","local exact job artifacts")
	approvalDir:=f.String("approval-directory","","local exact approval artifacts")
	sigID:=f.String("signature-id","","receipt signature UUIDv7")
	if err:=f.Parse(args);err!=nil{return err}
	if f.NArg()!=0||*sid==""{return fmt.Errorf("expected gMSA SID required")}
	var b []byte
	var err error
	if *jobDir!=""||*approvalDir!=""||*sigID!=""{
		b,err=buildADIngressFromArtifacts(*jobDir,*approvalDir,*sigID,os.Stdin)
	}else{b,err=readADIngressInput(os.Stdin)}
	if err!=nil{return err}
	defer clear(b)
	n,_:=syscall.UTF16PtrFromString(adCandidatePipe)
	// SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION: do not allow a
	// pipe server to impersonate the submitting administrator.
	pipe,err:=syscall.CreateFile(n,syscall.GENERIC_WRITE,0,nil,syscall.OPEN_EXISTING,0x00110000,0)
	if err!=nil{return err}
	defer syscall.CloseHandle(pipe)
	if err:=verifyADIngressServer(pipe,*sid);err!=nil{return err}
	var written uint32
	if err:=syscall.WriteFile(pipe,b,&written,nil);err!=nil{return err}
	if written!=uint32(len(b)){return fmt.Errorf("short AD ingress message write")}
	// A successful buffered write does not prove that the server read it.
	// Keep the client connected until the server consumes the message.
	// The server has a bounded receive deadline; this client is launched
	// under the operator's submission process deadline.
	if err:=syscall.FlushFileBuffers(pipe);err!=nil{return fmt.Errorf("AD ingress delivery flush: %w",err)}
	fmt.Println("AD_CANDIDATE_SUBMITTED_RESULT_NOT_ESTABLISHED")
	return nil
}

// Public signed artifacts are read from explicit paths. Only the
// exact 32-byte producer seed is read from stdin. No private frame
// is staged on disk by this process.
func buildADIngressFromArtifacts(jobDir,approvalDir,id string,seedInput io.Reader)(out []byte,err error){
	if !filepath.IsAbs(jobDir)||!filepath.IsAbs(approvalDir)||len(id)!=36{return nil,fmt.Errorf("exact artifact directories and signature UUID required")}
	seed,err:=io.ReadAll(io.LimitReader(seedInput,33))
	defer clear(seed)
	if err!=nil||len(seed)!=32{return nil,fmt.Errorf("exact 32-byte producer seed required on stdin")}
	b:=make([]byte,adIngressHeader,adIngressMax)
	defer func(){if err!=nil{clear(b)}}()
	copy(b,adIngressMagic)
	copy(b[24:60],id)
	copy(b[60:92],seed)
	for i,path:=range []string{filepath.Join(jobDir,"job.json"),filepath.Join(jobDir,"job.sig"),filepath.Join(approvalDir,"approval.json"),filepath.Join(approvalDir,"approval.sig")}{
		f,e:=os.Open(path)
		if e!=nil{return nil,e}
		raw,e:=io.ReadAll(io.LimitReader(f,adIngressMaxArtifact+1))
		e=errors.Join(e,f.Close())
		if e!=nil||len(raw)==0||len(raw)>adIngressMaxArtifact{return nil,fmt.Errorf("invalid signed artifact input")}
		binary.LittleEndian.PutUint32(b[8+i*4:],uint32(len(raw)))
		b=append(b,raw...)
	}
	r,err:=decodeADIngress(b)
	if err!=nil{return nil,err}
	r.close()
	return b,nil
}
