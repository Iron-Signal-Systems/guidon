// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/recovery"
)

func main() {
	const usage = "usage: guidon-ad discover|topology|metadata|vss-writers|vss-components|vss-scope|vss-ad-selection|vss-ad-plan|vss-system-state-plan|vss-system-state-file-plan|vss-system-state-critical-volumes|vss-system-state-volume-preflight|vss-system-state-capture-scope|vss-system-state-snapshot-fixture|vss-ad-boundaries|vss-ad-files|ad-services|ad-capture-contract|ad-scope-digests|ad-metadata-preview"
	if len(os.Args)>1 && os.Args[1]=="vss-system-state-snapshot-fixture" {
		os.Exit(runSystemStateSnapshotFixtureCLI(os.Args[2:]))
	}
	if len(os.Args)>1 && os.Args[1]=="ad-scope-digests" {
		if len(os.Args)!=3{fmt.Fprintln(os.Stderr,"usage: guidon-ad ad-scope-digests <reviewed contract JSON>");os.Exit(2)}
		info,err:=os.Stat(os.Args[2])
		if err!=nil||info.Size()>32<<20{fmt.Fprintln(os.Stderr,"contract missing or exceeds diagnostic size limit");os.Exit(1)}
		b,err:=os.ReadFile(os.Args[2])
		if err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		var c recovery.ADCaptureContract
		if err:=json.Unmarshal(b,&c);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		d,err:=recovery.InspectADScopeDigests(c)
		if err!=nil||d.ScopeSHA256!=c.ScopeCandidateSHA256{fmt.Fprintln(os.Stderr,"reviewed contract scope digest mismatch");os.Exit(1)}
		if err:=json.NewEncoder(os.Stdout).Encode(d);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		return
	}
	if len(os.Args)>1 && os.Args[1]=="ad-capture-contract" {
		f:=flag.NewFlagSet("ad-capture-contract",flag.ContinueOnError)
		target:=f.String("target","","optional fresh local destination drive")
		minimum:=f.Uint64("minimum-free-gib",0,"minimum available GiB")
		if err:=f.Parse(os.Args[2:]);err!=nil || f.NArg()!=0 || (*target=="")!=(*minimum==0) || *minimum>1<<34-1 {
			fmt.Fprintln(os.Stderr,"optional target requires explicit valid minimum capacity")
			os.Exit(2)
		}
		out,err:=recovery.InspectADCaptureContract(*target,*minimum<<30)
		if err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		enc:=json.NewEncoder(os.Stdout);enc.SetIndent("","  ")
		if err:=enc.Encode(out);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var result any
	var err error
	switch os.Args[1] {
	case "discover":
		result, err = ad.DiscoverLocal()
	case "topology":
		result, err = ad.DiscoverTopology()
	case "metadata":
		result, err = ad.DiscoverRecoveryMetadata()
	case "vss-writers":
		result, err = ad.DiscoverVSSWriters()
	case "vss-components":
		result, err = ad.DiscoverVSSComponents()
	case "vss-scope":
		result, err = recovery.InspectADWriterScope()
	case "vss-ad-selection":
		var inventory ad.VSSInventory
		inventory, err = ad.DiscoverVSSComponents()
		if err == nil {
			result, err = ad.SelectADWriterCandidates(inventory)
		}
	case "vss-ad-plan":
		result, err = recovery.InspectADRecoveryScopeCandidate()
	case "vss-system-state-plan":
		result, err = recovery.InspectADSystemStatePlan()
	case "vss-system-state-file-plan":
		result, err = recovery.InspectADSystemStateFilePlan()
	case "vss-system-state-critical-volumes":
		result, err = recovery.InspectADSystemStateCriticalVolumePlan()
	case "vss-system-state-volume-preflight":
		result, err = recovery.InspectADSystemStateVolumePreflight()
	case "vss-system-state-capture-scope":
		result, err = recovery.InspectADSystemStateCaptureScope()
	case "vss-ad-boundaries":
		result, err = recovery.InspectADRecoveryBoundaries()
	case "vss-ad-files":
		result, err = recovery.InspectADFilePreview()
	case "ad-services":
		result, err = recovery.InspectADDirectoryServices()
	case "ad-metadata-preview":
		result, err = recovery.InspectADMetadataPreview()
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
