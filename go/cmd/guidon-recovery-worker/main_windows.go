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
	if len(os.Args)<2 || os.Args[1]!="preflight" {
		fmt.Fprintln(os.Stderr,"usage: guidon-recovery-worker preflight -target H: -minimum-free-gib 64")
		os.Exit(2)
	}
	f:=flag.NewFlagSet("preflight",flag.ContinueOnError)
	target:=f.String("target","","local destination drive")
	minimum:=f.Uint64("minimum-free-gib",0,"minimum available GiB")
	if err:=f.Parse(os.Args[2:]);err!=nil || f.NArg()!=0 || *minimum==0 || *minimum>1<<34-1 {
		fmt.Fprintln(os.Stderr,"explicit target and valid minimum required")
		os.Exit(2)
	}
	p,err:=recovery.InspectDestination(*target,*minimum<<30)
	if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
	e:=json.NewEncoder(os.Stdout)
	e.SetIndent("","  ")
	if err:=e.Encode(p);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
