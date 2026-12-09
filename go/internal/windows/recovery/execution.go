// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"time"
)

type nativeCaptureResult struct {
	StartedUTC time.Time
	FinishedUTC time.Time
	ProcessID int
	ExitCode int
	State string
	Catalog *CatalogEvidence `json:"catalog,omitempty"`
}

type captureProcess interface {
	Start() error
	PID() int
	Wait() (int,error)
}

type stageSink interface {
	writeStage(captureStage,int,*int,time.Time) error
}

// executeRecordedCapture is called only by the reserved capture
// integration. It never retries or releases an operation reservation.
func executeRecordedCapture(process captureProcess,sink stageSink,now func() time.Time) (nativeCaptureResult,error) {
	r:=nativeCaptureResult{ExitCode:-1,State:"not_started"}
	if err:=sink.writeStage(stageIntent,0,nil,now());err!=nil {return r,err}
	r.StartedUTC=now()
	if err:=process.Start();err!=nil {
		r.State="native_start_failed"
		r.FinishedUTC=now()
		return r,errors.Join(err,sink.writeStage(stageStartFailed,0,nil,r.FinishedUTC))
	}
	r.ProcessID=process.PID()
	r.State="native_process_started"
	startErr:=sink.writeStage(stageStarted,r.ProcessID,nil,now())
	// A failed record must not abandon or automatically stop native backup.
	// Wait once, then preserve the unknown state for independent reconciliation.
	exit,waitErr:=process.Wait()
	r.FinishedUTC=now()
	r.ExitCode=exit
	if startErr!=nil {
		r.State="held_start_evidence_incomplete"
		return r,errors.Join(startErr,waitErr)
	}
	if exit<0 || (exit==0 && waitErr!=nil) {
		r.State="held_native_exit_indeterminate"
		return r,errors.Join(fmt.Errorf("native exit evidence indeterminate"),waitErr)
	}
	stage:=stageExitZero
	if exit!=0 {stage=stageExitFailed}
	if err:=sink.writeStage(stage,r.ProcessID,&exit,r.FinishedUTC);err!=nil {
		r.State="held_exit_evidence_incomplete"
		return r,errors.Join(err,waitErr)
	}
	r.State=string(stage)
	if stage==stageExitFailed {return r,errors.Join(fmt.Errorf("native backup exit %d",exit),waitErr)}
	return r,nil
}
