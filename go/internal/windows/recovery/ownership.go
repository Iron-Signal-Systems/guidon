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
	JobType string `json:"job_type"`
	JobStartUTC *time.Time `json:"job_start_utc"`
	EmptyJobPlaceholder bool `json:"empty_job_placeholder"`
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
		JobType string `json:"job_type"`
		JobStartUTC string `json:"job_start_utc"`
		JobEndUTC string `json:"job_end_utc"`
	}
	o.State="not_established"
	o.ObservedUTC=now.UTC()
	if err:=flatJSON(raw,&w,"policy_present","job_present","job_state","job_type","job_start_utc","job_end_utc");err!=nil {
		return o,err
	}
	if (w.PolicyPresent!="yes" && w.PolicyPresent!="no") || (w.JobPresent!="yes" && w.JobPresent!="no") {return o,fmt.Errorf("invalid presence flags")}
	o.PolicyPresent=w.PolicyPresent=="yes"
	o.JobPresent=w.JobPresent=="yes"
	o.JobState=w.JobState
	o.JobType=w.JobType
	if !o.JobPresent {
		if w.JobState!="none" || w.JobType!="none" || w.JobStartUTC!="none" || w.JobEndUTC!="none" {return o,fmt.Errorf("inconsistent absent job")}
	} else if w.JobState=="Unknown" && w.JobType=="None" && w.JobStartUTC=="none" && w.JobEndUTC=="none" {
		// DC16 Server 2016 native acceptance observed this exact empty job
		// object with no configured policy. Do not generalize unknown states.
		o.EmptyJobPlaceholder=true
	} else {
		switch w.JobState {
		case "Completed","Failed","Aborted","Cancelled","Canceled":
			if w.JobType=="None" || w.JobType=="none" || w.JobType=="Unknown" {return o,fmt.Errorf("terminal job type unavailable")}
			start,err:=time.Parse(time.RFC3339Nano,w.JobStartUTC)
			if err!=nil || start.IsZero() || start.After(now) {return o,fmt.Errorf("invalid terminal job start timestamp")}
			start=start.UTC();o.JobStartUTC=&start
			at,err:=time.Parse(time.RFC3339Nano,w.JobEndUTC)
			if err!=nil || at.IsZero() || at.After(now) || at.Before(start) {return o,fmt.Errorf("invalid terminal job timestamp")}
			at=at.UTC();o.JobEndUTC=&at
		default:
			o.State="held_active_or_unknown_native_job"
			return o,nil
		}
	}
	if o.PolicyPresent {o.State="held_configured_native_backup_policy"} else {o.State="no_active_job_or_policy_observed"}
	return o,nil
}
