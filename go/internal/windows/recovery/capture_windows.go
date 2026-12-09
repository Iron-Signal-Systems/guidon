// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"runtime"
		"syscall"
	"time"
	"unsafe"
)

type wbadminProcess struct { cmd *exec.Cmd; telemetry *captureTelemetry }

func (p wbadminProcess) Start() error {
	return p.cmd.Start()
}
func (p wbadminProcess) PID() int {return p.cmd.Process.Pid}
func (p wbadminProcess) Wait() (int,error) {
	// executeRecordedCapture has attempted durable started evidence before Wait.
	_=p.telemetry.emit("native_process_waiting",p.cmd.Process.Pid)
	done:=make(chan struct{})
	finished:=make(chan struct{})
	go func(){
		defer close(finished)
		ticker:=time.NewTicker(30*time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:return
			case <-ticker.C:_=p.telemetry.emit("native_process_waiting",0)
			}
		}
	}()
	err:=p.cmd.Wait()
	close(done)
	<-finished
	_=p.telemetry.emit("native_process_wait_returned",0)
	if p.cmd.ProcessState==nil {return -1,err}
	return p.cmd.ProcessState.ExitCode(),err
}

// runNativeCapture accepts only the verified live plan and its reserved
// operation. Only the approved local lab service calls the integration.
func runNativeCapture(plan CapturePlan,reservation *localReservation,output io.Writer) (nativeCaptureResult,error) {
	r:=nativeCaptureResult{ExitCode:-1,State:"not_started"}
	if output==nil || reservation==nil || reservation.last!=stageReserved || reservation.failed || reservation.operation==0 {
		return r,fmt.Errorf("verified destination reservation and output required")
	}
	p:=plan.Preflight
	g,err:=guidRoot(p.Destination.VolumeGUID)
	if err!=nil || g!=reservation.record.DestinationGUID ||
		p.DestinationLayout.DiskID!=reservation.record.DestinationDiskID ||
		plan.PlanSHA256!=reservation.record.PlanSHA256 {
		return r,fmt.Errorf("capture plan differs from reservation")
	}
	root:=p.Destination.Drive
	if len(root)!=3 {return r,fmt.Errorf("invalid observed destination drive")}
	args,err:=captureArgs(root[:2])
	if err!=nil {return r,err}
	args[2]="-backupTarget:"+g
	// The explicit list covers AD source volumes; -allCritical covers the
	// Windows provider list including EFI/unlettered system volumes.
	include,err:=explicitSourceArgument(g,p.ObservedSources)
	if err!=nil {return r,err}
	args=append(args,include)
	dir,err:=backupSystemDirectory()
	if err!=nil {return r,err}
	cmd:=exec.Command(filepath.Join(dir,"wbadmin.exe"),args...)
	cmd.Dir=dir
	telemetry:=newCaptureTelemetry(output,reservation.record.OperationID)
	if err:=telemetry.emit("native_capture_prepared",0);err!=nil {return r,err}
	cmd.Stdout=telemetry
	cmd.Stderr=telemetry
	r,err=executeRecordedCapture(wbadminProcess{cmd,telemetry},reservation,func() time.Time{return time.Now().UTC()})
	logErr:=telemetry.emit(r.State,r.ProcessID)
	if err==nil && logErr!=nil {return r,logErr}
	return r,err
}

func backupSystemDirectory() (string,error) {
	buf := make([]uint16,32768)
	proc := kernel.NewProc("GetSystemDirectoryW")
	if err := proc.Find(); err != nil { return "",err }
	n,_,e := proc.Call(uintptr(unsafe.Pointer(&buf[0])),uintptr(len(buf)))
	runtime.KeepAlive(buf)
	if n == 0 { return "",fmt.Errorf("GetSystemDirectoryW: %w",e) }
	if n >= uintptr(len(buf)) || buf[n] != 0 { return "",fmt.Errorf("invalid system directory") }
	dir := syscall.UTF16ToString(buf[:n])
	if !filepath.IsAbs(dir) { return "",fmt.Errorf("system directory not absolute") }
	return dir,nil
}
