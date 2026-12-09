// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"testing"
	"time"
)

type fakeProcess struct { started,waited int; startErr,waitErr error; exit int }
func (p *fakeProcess) Start() error {p.started++;return p.startErr}
func (p *fakeProcess) PID() int {return 42}
func (p *fakeProcess) Wait() (int,error) {p.waited++;return p.exit,p.waitErr}
type fakeStages struct { stages []captureStage; fail captureStage }
func (s *fakeStages) writeStage(stage captureStage,pid int,exit *int,at time.Time) error {
	s.stages=append(s.stages,stage)
	if s.fail==stage {return errors.New("state write failed")}
	return nil
}

func TestRecordedExecution(t *testing.T) {
	for _,c:=range []struct{name string; fail captureStage; startErr bool; exit int; starts,waits int; state string}{
		{"success","",false,0,1,1,string(stageExitZero)},
		{"intent failure",stageIntent,false,0,0,0,"not_started"},
		{"start failure","",true,0,1,0,"native_start_failed"},
		{"start record failure",stageStarted,false,0,1,1,"held_start_evidence_incomplete"},
		{"exit record failure",stageExitZero,false,0,1,1,"held_exit_evidence_incomplete"},
		{"native failure","",false,2,1,1,string(stageExitFailed)},
		{"unknown exit","",false,-1,1,1,"held_native_exit_indeterminate"},
	} {
		t.Run(c.name,func(t *testing.T){
			p:=&fakeProcess{exit:c.exit}
			if c.startErr {p.startErr=errors.New("start failed")}
			s:=&fakeStages{fail:c.fail}
			r,err:=executeRecordedCapture(p,s,time.Now)
			if p.started!=c.starts || p.waited!=c.waits || r.State!=c.state || (err==nil)!=(c.name=="success") {t.Fatalf("%+v %v %+v",r,err,p)}
			if len(s.stages)==0 || s.stages[0]!=stageIntent {t.Fatal("missing prelaunch intent")}
			if c.fail==stageStarted && len(s.stages)!=2 {t.Fatal("advanced after failed start record")}
		})
	}
}
