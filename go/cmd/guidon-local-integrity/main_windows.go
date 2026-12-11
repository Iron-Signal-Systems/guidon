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
	f:=flag.NewFlagSet("guidon-local-integrity",flag.ContinueOnError)
	drive:=f.String("target","","local destination")
	volume:=f.String("volume-guid","","exact destination volume")
	disk:=f.String("disk-id","","exact destination disk ID")
	op:=f.String("operation-id","","completed capture operation ID")
	set:=f.String("backup-set-id","","exact native backup set")
	snapshot:=f.String("snapshot-id","","exact native snapshot")
	if err:=f.Parse(os.Args[1:]);err!=nil || f.NArg()!=0 {os.Exit(2)}
	b,err:=recovery.ObserveIntegrityBaseline(*drive,*volume,*disk,*op,*set,*snapshot)
	if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
	// Output only after successful observation. The caller is responsible
	// for preserving these bytes outside the backup destination.
	if err:=json.NewEncoder(os.Stdout).Encode(b);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
