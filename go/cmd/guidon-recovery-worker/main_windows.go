// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/recovery"
)

func main() {
	if len(os.Args)>1 && (os.Args[1]=="service-ad-candidate"||os.Args[1]=="submit-ad-candidate"){
		var err error
		if os.Args[1]=="service-ad-candidate"{err=runADCandidateService(os.Args[2:])}else{err=submitADCandidate(os.Args[2:])}
		if err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		return
	}
	if len(os.Args)==2 && os.Args[1]=="backup-ownership" {
		o,err:=recovery.InspectBackupOwnership()
		if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		if err:=json.NewEncoder(os.Stdout).Encode(o);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		return
	}
	if len(os.Args)>1 && os.Args[1]=="catalog" {
		f:=flag.NewFlagSet("catalog",flag.ContinueOnError)
		drive:=f.String("target","","local backup destination")
		volume:=f.String("volume-guid","","expected local volume GUID")
		if err:=f.Parse(os.Args[2:]);err!=nil || f.NArg()!=0 {os.Exit(2)}
		o,err:=recovery.InspectLocalCatalog(*drive,*volume)
		if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		e:=json.NewEncoder(os.Stdout);e.SetIndent("","  ")
		if err:=e.Encode(o);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		return
	}
	if len(os.Args)>1 && (os.Args[1]=="install-plan-probe" || os.Args[1]=="service-plan" || os.Args[1]=="install-lab-capture" || os.Args[1]=="service-lab-capture") {
		install:=os.Args[1]=="install-plan-probe" || os.Args[1]=="install-lab-capture"
		capture:=os.Args[1]=="install-lab-capture" || os.Args[1]=="service-lab-capture"
		p,err:=parsePlanOptions(os.Args[2:],install,capture)
		if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(2)}
		if install {err=installPlanService(p)} else {err=runPlanService(p)}
		if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		if install {if capture {fmt.Println("LAB_CAPTURE_SERVICE_REGISTERED_NOT_STARTED")} else {fmt.Println("PLAN_PROBE_SERVICE_REGISTRATION_PASS")}}
		return
	}
	if len(os.Args)==4 && (os.Args[1]=="identity" || os.Args[1]=="service-probe") && os.Args[2]=="-expected-sid" {
		if os.Args[1]=="service-probe" {
			if err:=runProbeService(os.Args[3]);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
			return
		}
		i,err:=recovery.ObserveWorkerIdentity(os.Args[3])
		if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		if err:=json.NewEncoder(os.Stdout).Encode(i);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		return
	}
	if len(os.Args)<2 || (os.Args[1]!="preflight" && os.Args[1]!="plan") {
		fmt.Fprintln(os.Stderr,"usage: guidon-recovery-worker preflight|plan -target H: -minimum-free-gib 64")
		os.Exit(2)
	}
	f:=flag.NewFlagSet(os.Args[1],flag.ContinueOnError)
	target:=f.String("target","","local destination drive")
	minimum:=f.Uint64("minimum-free-gib",0,"minimum available GiB")
	if err:=f.Parse(os.Args[2:]);err!=nil || f.NArg()!=0 || *minimum==0 || *minimum>1<<34-1 {
		fmt.Fprintln(os.Stderr,"explicit target and valid minimum required")
		os.Exit(2)
	}
	var p any
	var err error
	if os.Args[1]=="plan" {p,err=recovery.InspectCapturePlan(*target,*minimum<<30)} else {p,err=recovery.InspectDestination(*target,*minimum<<30)}
	if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
	e:=json.NewEncoder(os.Stdout)
	e.SetIndent("","  ")
	if err:=e.Encode(p);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
