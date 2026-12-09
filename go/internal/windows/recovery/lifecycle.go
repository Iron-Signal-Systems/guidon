// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"fmt"
	"time"
)

type captureStage string

const (
	stageReserved captureStage = "destination_reserved"
	stageIntent captureStage = "native_start_intent"
	stageStarted captureStage = "native_process_started"
	stageStartFailed captureStage = "native_start_failed"
	stageExitZero captureStage = "native_exit_zero_catalog_unverified"
	stageExitFailed captureStage = "native_exit_failed_or_interrupted"
)

func nextStage(current,next captureStage) bool {
	switch current {
	case stageReserved:
		return next==stageIntent
	case stageIntent:
		return next==stageStarted || next==stageStartFailed
	case stageStarted:
		return next==stageExitZero || next==stageExitFailed
	default:
		return false
	}
}

// reservationRecord contains only bounded binding evidence, not the signed
// policy body or private material.
type reservationRecord struct {
	OperationID string `json:"operation_id"`
	PolicySHA256 string `json:"policy_sha256"`
	PlanSHA256 string `json:"plan_sha256"`
	DestinationGUID string `json:"destination_volume_guid"`
	DestinationDiskID string `json:"destination_disk_id"`
	CreatedUTC time.Time `json:"created_utc"`
}

func newReservationRecord(p CapturePolicy,policySHA,diskID string,now time.Time) (reservationRecord,error) {
	var r reservationRecord
	if err:=p.validate(now);err!=nil {return r,err}
	if !validDigest(policySHA) || !uuid(diskID,false) || diskID=="00000000-0000-0000-0000-000000000000" {
		return r,fmt.Errorf("invalid reservation binding")
	}
	return reservationRecord{p.OperationID,policySHA,p.PlanSHA256,p.DestinationVolumeGUID,diskID,now.UTC()},nil
}

type stageRecord struct {
	OperationID string `json:"operation_id"`
	Stage captureStage `json:"stage"`
	ObservedUTC time.Time `json:"observed_utc"`
	ProcessID int `json:"process_id"`
	ExitCode *int `json:"exit_code,omitempty"`
}

func encodeStage(r stageRecord) ([]byte,error) {
	if !uuid(r.OperationID,true) || r.ObservedUTC.IsZero() || r.ProcessID<0 {return nil,fmt.Errorf("invalid stage record")}
	switch r.Stage {
	case stageReserved,stageIntent,stageStartFailed:
		if r.ProcessID!=0 || r.ExitCode!=nil {return nil,fmt.Errorf("unexpected native process evidence")}
	case stageStarted:
		if r.ProcessID==0 || r.ExitCode!=nil {return nil,fmt.Errorf("invalid start evidence")}
	case stageExitZero,stageExitFailed:
		if r.ProcessID==0 || r.ExitCode==nil || (*r.ExitCode==0)!=(r.Stage==stageExitZero) {return nil,fmt.Errorf("invalid exit evidence")}
	default:
		return nil,fmt.Errorf("unsupported stage")
	}
	return json.Marshal(r)
}

// restartDisposition never treats a missing terminal stage as a safe retry.
func restartDisposition(last captureStage) string {
	switch last {
	case stageReserved,stageIntent,stageStarted:
		return "held_interrupted_or_indeterminate"
	case stageStartFailed,stageExitFailed:
		return "held_failure"
	case stageExitZero:
		return "held_catalog_unverified"
	default:
		return "held_unknown_or_incomplete"
	}
}
