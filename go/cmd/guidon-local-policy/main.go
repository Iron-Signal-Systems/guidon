// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/recovery"
)

func main() {
	if err:=run(os.Args[1:]);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}

func run(args []string) error {
	if len(args)>0{switch args[0]{
	case "ad-issue-job":return adIssueJob(args[1:])
	case "ad-approve-job":return adApproveJob(args[1:])
	case "ad-generate-custody":return adGenerateCustody(args[1:])
	}}
	f:=flag.NewFlagSet("guidon-local-policy",flag.ContinueOnError)
	var r recovery.LabPolicyRequest
	var out,review string
	var gib uint64
	var confirm bool
	f.StringVar(&r.Host,"host","","reviewed DC FQDN")
	f.StringVar(&r.DomainGUID,"domain-guid","","reviewed domain GUID")
	f.StringVar(&r.WorkerSID,"worker-sid","","reviewed gMSA SID")
	f.StringVar(&r.Drive,"target","","reviewed destination drive")
	f.StringVar(&r.VolumeGUID,"volume-guid","","reviewed destination GUID")
	f.StringVar(&r.PlanSHA256,"plan-sha256","","reviewed plan digest")
	f.StringVar(&review,"confirm-plan-sha256","","independent explicit confirmation of reviewed digest")
	f.Uint64Var(&gib,"minimum-free-gib",0,"minimum available GiB")
	f.DurationVar(&r.Lifetime,"lifetime",0,"explicit validity duration (max 24h)")
	f.StringVar(&out,"output","","new output directory")
	f.BoolVar(&confirm,"issue-one-use-lab-policy",false,"explicitly issue a one-use draft lab policy")
	if err:=f.Parse(args);err!=nil {return err}
	if f.NArg()!=0 || !confirm || r.PlanSHA256=="" || review!=r.PlanSHA256 ||
		gib==0 || gib>(1<<34)-1 || !filepath.IsAbs(out) {
		return fmt.Errorf("explicit reviewed scope, matching digest confirmation, capacity and absolute new output directory required")
	}
	r.MinimumAvailableBytes=gib<<30
	a,err:=recovery.IssueOneUseLabCapturePolicy(r,time.Now())
	if err!=nil {return err}
	if err:=os.Mkdir(out,0700);err!=nil {return fmt.Errorf("new output directory: %w",err)}
	for _,v:=range []struct{name string;data []byte}{
		{"capture-policy.json",a.Payload},{"capture-signature.json",a.Signature},
		{"capture-public-key.bin",a.PublicKey},{"capture-key-pin.txt",[]byte(a.KeyPin+"\n")},
	} {
		if err:=writeNew(filepath.Join(out,v.name),v.data);err!=nil {return fmt.Errorf("partial output retained: %w",err)}
	}
	fmt.Println("DRAFT_LOCAL_CAPTURE_POLICY_ISSUED")
	fmt.Println("Operation ID:",a.OperationID)
	fmt.Println("Authority pin:",a.KeyPin)
	fmt.Println("Plan digest:",r.PlanSHA256)
	fmt.Println("Execution approval: not established")
	return nil
}

func writeNew(path string,b []byte) error {
	f,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
	if err!=nil {return err}
	n,err:=f.Write(b)
	if err==nil && n!=len(b) {err=io.ErrShortWrite}
	if err==nil {err=f.Sync()}
	closeErr:=f.Close()
	if err!=nil {return err}
	return closeErr
}
