// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/recovery"
)

func main() {
	if len(os.Args)>1&&os.Args[1]=="ad-verify-candidate"{os.Exit(verifyADCandidate(os.Args[2:]))}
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

// Separate AD verification command; legacy native backup integrity
// behavior remains unchanged. All inputs are local paths or independently
// reviewed identities, not recovery instructions or arbitrary source paths.
func verifyADCandidate(args []string)int{
	f:=flag.NewFlagSet("ad-verify-candidate",flag.ContinueOnError)
	var q recovery.ADCandidateVerificationRequest
	f.StringVar(&q.Directory,"directory","","local encrypted candidate directory")
	f.StringVar(&q.OperationID,"operation-id","","independent operation UUID")
	f.StringVar(&q.ReceiptSHA256,"receipt-sha256","","independent receipt digest")
	f.StringVar(&q.CommitSHA256,"commit-sha256","","independent commit digest")
	f.StringVar(&q.JobSHA256,"job-sha256","","independent signed job digest")
	f.StringVar(&q.ApprovalSHA256,"approval-sha256","","independent signed approval digest")
	f.StringVar(&q.ProfileSHA256,"profile-sha256","","reviewed profile digest")
	f.StringVar(&q.ScopeSHA256,"scope-sha256","","reviewed scope digest")
	f.StringVar(&q.SnapshotSetID,"snapshot-set-id","","journaled snapshot set UUID")
	f.StringVar(&q.ProducerPublicPath,"producer-public","","protected producer public key path")
	f.StringVar(&q.ProducerPin,"producer-pin","","independent producer pin")
	f.StringVar(&q.RecipientPrivatePath,"recipient-private","","local recipient private key path")
	f.StringVar(&q.RecipientPin,"recipient-pin","","independent recipient pin")
	f.BoolVar(&q.ReviewCoverage,"review-coverage",false,"recompute authenticated snapshot inventory and component accounting")
	f.BoolVar(&q.RestorePreflight,"restore-preflight",false,"read-only authenticated native stream and staging plan review")
	f.BoolVar(&q.ReviewWriterContracts,"review-writer-contracts",false,"examine authenticated saved VSS writer documents without writer events")
	f.BoolVar(&q.ReviewRequester,"review-requester",false,"inspect authenticated saved requester component selection and metadata")
	f.BoolVar(&q.ShowNTDSMetadataSample,"show-ntds-metadata-sample",false,"explicit lab diagnostic: show bounded NTDS metadata only with requester review")
	if err:=f.Parse(args);err!=nil||f.NArg()!=0{return 2}
	out,err:=recovery.VerifyADCandidatePackage(q,time.Now().UTC())
	if err!=nil{fmt.Fprintln(os.Stderr,err);return 1}
	if err:=json.NewEncoder(os.Stdout).Encode(out);err!=nil{return 1}
	return 0
}
