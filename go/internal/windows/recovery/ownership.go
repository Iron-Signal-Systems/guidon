// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"time"
)

type BackupOwnershipObservation struct {
	PolicyPresent bool `json:"policy_present"`
	JobPresent bool `json:"job_present"`
	JobState string `json:"job_state"`
	JobEndUTC *time.Time `json:"job_end_utc"`
	State string `json:"state"`
	ObservedUTC time.Time `json:"observed_utc"`
}

func decodeOwnership(raw []byte,now time.Time) (BackupOwnershipObservation,error) {
	var o BackupOwnershipObservation
	var w struct {
		PolicyPresent string `json:"policy_present"`
		JobPresent string `json:"job_present"`
		JobState string `json:"job_state"`
		JobEndUTC string `json:"job_end_utc"`
	}
	o.State="not_established"
	o.ObservedUTC=now.UTC()
	if err:=flatJSON(raw,&w,"policy_present","job_present","job_state","job_end_utc");err!=nil {
		return o,err
	}
	if (w.PolicyPresent!="yes" && w.PolicyPresent!="no") || (w.JobPresent!="yes" && w.JobPresent!="no") {return o,fmt.Errorf("invalid presence flags")}
	o.PolicyPresent=w.PolicyPresent=="yes"
	o.JobPresent=w.JobPresent=="yes"
	o.JobState=w.JobState
	if !o.JobPresent {
		if w.JobState!="none" || w.JobEndUTC!="none" {return o,fmt.Errorf("inconsistent absent job")}
	} else {
		switch w.JobState {
		case "Completed","Failed","Aborted","Cancelled","Canceled":
			at,err:=time.Parse(time.RFC3339Nano,w.JobEndUTC)
			if err!=nil || at.IsZero() || at.After(now) {return o,fmt.Errorf("invalid terminal job timestamp")}
			at=at.UTC();o.JobEndUTC=&at
		default:
			o.State="held_active_or_unknown_native_job"
			return o,nil
		}
	}
	if o.PolicyPresent {o.State="held_configured_native_backup_policy"} else {o.State="no_active_job_or_policy_observed"}
	return o,nil
}
