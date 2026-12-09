// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ProbeDiagnostic records separate read-only boundaries, not authorization.
type ProbeDiagnostic struct {
	Check string `json:"check"`
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

type PlanDiagnostics struct {
	ObservedUTC time.Time `json:"observed_utc"`
	Checks []ProbeDiagnostic `json:"checks"`
}

// DiagnosePlan runs independent checks only when a plan fails. It performs
// no permission changes or privilege adjustment, and does not authorize capture.
func DiagnosePlan(drive string,minimum uint64) PlanDiagnostics {
	d:=PlanDiagnostics{}
	run:=func(name string,check func() error) {
		o:=ProbeDiagnostic{Check:name,State:"pass"}
		if err:=check();err!=nil {o.State="failed";o.Error=err.Error();if len(o.Error)>1024 {o.Error=o.Error[:1024]}}
		d.Checks=append(d.Checks,o)
	}
	root,err:=driveRoot(drive)
	if err!=nil {d.Checks=append(d.Checks,ProbeDiagnostic{"destination syntax","failed",err.Error()});return d}
	var g string
	run("destination volume GUID",func() error {var e error;g,e=volumeGUID(root);return e})
	run("destination root enumeration",func() error{return requireFresh(root)})
	run("destination volume inspection",func() error {v,e:=inspectVolume(root);if e!=nil{return e};return validateCapacity(v,minimum)})
	if g!="" {
		run("destination raw volume extent",func() error {_,_,_,e:=destinationExtent(g);return e})
		run("destination physical disk layout",func() error {n,e:=singleDisk(g);if e!=nil{return e};_,e=inspectDiskLayout(n);return e})
	}
	run("AD topology",func() error{_,e:=ad.DiscoverTopology();return e})
	run("AD recovery metadata",func() error{_,e:=ad.DiscoverRecoveryMetadata();return e})
	run("Windows directory and resolved source",func() error{w,e:=windowsDirectory();if e!=nil{return e};_,_,e=resolveSource(w);return e})
	run("WSB critical volume provider",func() error{_,e:=providerCriticalVolumes();return e})
	run("WSB ownership provider",func() error{o,e:=InspectBackupOwnership();if e!=nil{return e};if o.State!="no_active_job_or_policy_observed"{return fmt.Errorf("%s",o.State)};return nil})
	d.ObservedUTC=time.Now().UTC()
	return d
}
