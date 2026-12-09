// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"time"
)

func TestCaptureTransitions(t *testing.T) {
	for _,pair:=range [][2]captureStage{{stageReserved,stageIntent},{stageIntent,stageStarted},{stageIntent,stageStartFailed},{stageStarted,stageExitZero},{stageStarted,stageExitFailed}} {
		if !nextStage(pair[0],pair[1]) {t.Fatal(pair)}
	}
	for _,pair:=range [][2]captureStage{{stageReserved,stageStarted},{stageIntent,stageExitZero},{stageStarted,stageStarted},{stageExitZero,stageIntent},{stageStartFailed,stageIntent},{stageExitFailed,stageIntent}} {
		if nextStage(pair[0],pair[1]) {t.Fatal("unsafe transition",pair)}
	}
	if restartDisposition(stageIntent)!="held_interrupted_or_indeterminate" || restartDisposition(stageExitZero)!="held_catalog_unverified" || restartDisposition("")!="held_unknown_or_incomplete" {t.Fatal("unsafe restart classification")}
}

func TestStageEvidence(t *testing.T) {
	r:=stageRecord{OperationID:"019b0000-0000-7000-8000-000000000001",Stage:stageExitZero,ObservedUTC:time.Now().UTC(),ProcessID:42}
	if _,err:=encodeStage(r);err==nil {t.Fatal("exit without code")}
	zero,one:=0,1
	r.ExitCode=&one
	if _,err:=encodeStage(r);err==nil {t.Fatal("nonzero success")}
	r.ExitCode=&zero
	if _,err:=encodeStage(r);err!=nil {t.Fatal(err)}
	r.Stage=stageStarted
	if _,err:=encodeStage(r);err==nil {t.Fatal("started with exit code")}
}
