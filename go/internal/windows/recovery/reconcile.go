// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// StateObservation is a read-only summary, never a release authorization.
type StateObservation struct {
	AuthorityPin string `json:"authority_pin"`
	OperationCount int `json:"operation_count"`
	DestinationCount int `json:"destination_count"`
	TargetDiskID string `json:"target_disk_id"`
	TargetState string `json:"target_state"`
	TargetOperationID string `json:"target_operation_id,omitempty"`
	TargetLastStage string `json:"target_last_stage,omitempty"`
	InconsistentCount int `json:"inconsistent_count"`
	ObservedUTC time.Time `json:"observed_utc"`
}

func decodeReservation(raw []byte) (reservationRecord,error) {
	var r reservationRecord
	if len(raw)==0 || len(raw)>maxPolicyBytes {return r,fmt.Errorf("invalid reservation length")}
	if err:=json.Unmarshal(raw,&r);err!=nil {return r,err}
	// These are our own producer records, not external JSON. Exact producer
	// serialization rejects duplicates, unknown members and alternate encodings.
	canonical,err:=json.Marshal(r)
	if err!=nil || !bytes.Equal(raw,canonical) {return r,fmt.Errorf("noncanonical reservation record")}
	if !uuid(r.OperationID,true) || !validDigest(r.PolicySHA256) || !validDigest(r.PlanSHA256) ||
		!uuid(r.DestinationDiskID,false) || r.DestinationDiskID=="00000000-0000-0000-0000-000000000000" ||
		ValidateVolumeRoot(r.DestinationGUID)!=nil || r.CreatedUTC.IsZero() {return r,fmt.Errorf("invalid reservation binding")}
	return r,nil
}

func decodeStage(raw []byte) (stageRecord,error) {
	var r stageRecord
	if len(raw)==0 || len(raw)>maxPolicyBytes {return r,fmt.Errorf("invalid stage length")}
	if err:=json.Unmarshal(raw,&r);err!=nil {return r,err}
	b,err:=encodeStage(r)
	if err!=nil || !bytes.Equal(b,raw) {return r,fmt.Errorf("invalid or noncanonical stage record")}
	return r,nil
}

// reconcileStages validates the entire stage set as one legal prefix.
// Registry enumeration order is irrelevant. No stage permits automatic retry.
func reconcileStages(r reservationRecord,stages map[captureStage]stageRecord) (captureStage,error) {
	last:=captureStage("")
	at:=r.CreatedUTC
	pid:=0
	count:=0
	for {
		var choices []captureStage
		switch last {
		case "": choices=[]captureStage{stageReserved}
		case stageReserved: choices=[]captureStage{stageIntent}
		case stageIntent: choices=[]captureStage{stageStarted,stageStartFailed}
		case stageStarted: choices=[]captureStage{stageExitZero,stageExitFailed}
		}
		var selected captureStage
		for _,s:=range choices {
			if _,ok:=stages[s];ok {
				if selected!="" {return last,fmt.Errorf("conflicting stages")}
				selected=s
			}
		}
		if selected=="" {break}
		v:=stages[selected]
		if v.OperationID!=r.OperationID || v.Stage!=selected || v.ObservedUTC.Before(at) {return last,fmt.Errorf("stage binding or timestamp mismatch")}
		if _,err:=encodeStage(v);err!=nil {return last,err}
		if selected==stageStarted {pid=v.ProcessID}
		if (selected==stageExitZero || selected==stageExitFailed) && v.ProcessID!=pid {return last,fmt.Errorf("stage PID mismatch")}
		at=v.ObservedUTC
		last=selected
		count++
	}
	if count!=len(stages) {return last,fmt.Errorf("unknown or skipped stage")}
	return last,nil
}
