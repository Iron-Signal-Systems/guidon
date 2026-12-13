// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/recovery"
)

func adPin(b []byte)string{d:=sha256.Sum256(b);return "sha256:"+hex.EncodeToString(d[:])}
func adReadSmall(path string,max int)([]byte,error){
	f,err:=os.Open(path)
	if err!=nil{return nil,err}
	defer f.Close()
	b,err:=io.ReadAll(io.LimitReader(f,int64(max)+1))
	if err!=nil||len(b)==0||len(b)>max{return nil,fmt.Errorf("invalid bounded input")}
	return b,nil
}

func adWriteArtifacts(out,prefix string,a recovery.ADLabArtifacts)error{
	if !filepath.IsAbs(out){return fmt.Errorf("absolute new output directory required")}
	if err:=os.Mkdir(out,0700);err!=nil{return err}
	for _,v:=range []struct{name string;data []byte}{
		{prefix+".json",a.Payload},{prefix+".sig",a.Signature},{prefix+".pub",a.PublicKey},
		{prefix+".pin.txt",[]byte(a.KeyPin+"\n")},
	}{
		if err:=writeNew(filepath.Join(out,v.name),v.data);err!=nil{return fmt.Errorf("partial issuance output retained: %w",err)}
	}
	fmt.Println("Operation ID:",a.OperationID)
	fmt.Println("Artifact SHA256:",adPin(a.Payload))
	fmt.Println("Authority pin:",a.KeyPin)
	return nil
}

func adIssueJob(args []string)error{
	f:=flag.NewFlagSet("ad-issue-job",flag.ContinueOnError)
	var r recovery.ADLabJobRequest
	var out,confirm string
	var gib uint64
	var reviewed bool
	f.StringVar(&r.Host,"host","","reviewed DC FQDN")
	f.StringVar(&r.DomainGUID,"domain-guid","","domain GUID")
	f.StringVar(&r.DomainSID,"domain-sid","","domain SID")
	f.StringVar(&r.WorkerSID,"worker-sid","","worker SID")
	f.StringVar(&r.Drive,"target","","reviewed destination drive")
	f.StringVar(&r.VolumeGUID,"volume-guid","","destination GUID root")
	f.StringVar(&r.DiskID,"disk-id","","GPT disk ID")
	f.StringVar(&r.ProfileSHA256,"profile-sha256","","reviewed profile digest")
	f.StringVar(&r.ScopeSHA256,"scope-sha256","","reviewed scope digest")
	f.StringVar(&confirm,"confirm-scope-sha256","","explicit confirmation")
	f.StringVar(&out,"output","","new output directory")
	f.Uint64Var(&gib,"minimum-free-gib",0,"minimum free GiB")
	f.DurationVar(&r.Lifetime,"lifetime",0,"job lifetime")
	f.BoolVar(&reviewed,"issue-candidate-job",false,"explicit engineering candidate intent")
	f.BoolVar(&r.FullWriterCandidate,"full-writer-candidate",false,"explicit AD-only VSS FULL writer semantics, never successful completion")
	if err:=f.Parse(args);err!=nil{return err}
	if f.NArg()!=0||!reviewed||confirm==""||confirm!=r.ScopeSHA256||gib==0||gib>1<<34-1||!filepath.IsAbs(out){return fmt.Errorf("explicit reviewed candidate job required")}
	r.MinimumAvailableBytes=gib<<30
	a,err:=recovery.IssueADLabJob(r,time.Now())
	if err!=nil{return err}
	if err:=adWriteArtifacts(out,"job",a);err!=nil{return err}
	fmt.Println("AD_CANDIDATE_JOB_ISSUED_APPROVAL_NOT_ESTABLISHED")
	return nil
}

func adApproveJob(args []string)error{
	f:=flag.NewFlagSet("ad-approve-job",flag.ContinueOnError)
	var input,out,pin,digest,op string
	var lifetime time.Duration
	var confirm bool
	f.StringVar(&input,"job-directory","","reviewed job artifacts")
	f.StringVar(&out,"output","","new approval output directory")
	f.StringVar(&pin,"job-pin","","independent job key pin")
	f.StringVar(&digest,"job-sha256","","exact reviewed job digest")
	f.StringVar(&op,"approve-operation","","exact operation UUID")
	f.DurationVar(&lifetime,"lifetime",0,"approval lifetime, max 15m")
	f.BoolVar(&confirm,"approve-candidate-only",false,"explicit approval for candidate capture only")
	if err:=f.Parse(args);err!=nil{return err}
	if f.NArg()!=0||!confirm||!filepath.IsAbs(input)||!filepath.IsAbs(out){return fmt.Errorf("explicit candidate approval required")}
	j,err:=adReadSmall(filepath.Join(input,"job.json"),8192)
	if err!=nil{return err}
	s,err:=adReadSmall(filepath.Join(input,"job.sig"),8192)
	if err!=nil{return err}
	pub,err:=adReadSmall(filepath.Join(input,"job.pub"),32)
	if err!=nil{return err}
	a,err:=recovery.IssueADLabApproval(j,s,ed25519.PublicKey(pub),pin,digest,op,lifetime,time.Now())
	if err!=nil{return err}
	if err:=adWriteArtifacts(out,"approval",a);err!=nil{return err}
	fmt.Println("AD_CANDIDATE_APPROVAL_ISSUED_NATIVE_ADMISSION_PENDING")
	return nil
}

// Generate private material ONLY on an independently secured
// administration/recovery workstation. Windows mode bits do not
// establish an ACL; the operator must verify the parent directory ACL
// before running. Never copy the recovery private key onto the DC.
func adGenerateCustody(args []string)error{
	f:=flag.NewFlagSet("ad-generate-custody",flag.ContinueOnError)
	out:=f.String("output","","new directory under reviewed protected parent")
	confirm:=f.Bool("confirm-off-dc-protected-custody",false,"explicit independent custody confirmation")
	if err:=f.Parse(args);err!=nil{return err}
	if f.NArg()!=0||!*confirm||!filepath.IsAbs(*out){return fmt.Errorf("explicit protected off-DC custody required")}
	pub,priv,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{return err}
	defer clear(priv)
	seed:=priv.Seed()
	defer clear(seed)
	key,err:=rsa.GenerateKey(rand.Reader,3072)
	if err!=nil{return err}
	der,err:=x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err!=nil{return err}
	secret:=x509.MarshalPKCS1PrivateKey(key)
	defer clear(secret)
	if err:=os.Mkdir(*out,0700);err!=nil{return err}
	for _,v:=range []struct{name string;data []byte}{
		{"producer.pub",pub},{"producer.seed",seed},{"recipient.pub.der",der},{"recipient.private.der",secret},
		{"producer.pin.txt",[]byte(adPin(pub)+"\n")},{"recipient.pin.txt",[]byte(adPin(der)+"\n")},
	}{
		if err:=writeNew(filepath.Join(*out,v.name),v.data);err!=nil{return fmt.Errorf("partial custody output retained: %w",err)}
	}
	fmt.Println("Producer pin:",adPin(pub))
	fmt.Println("Recipient pin:",adPin(der))
	fmt.Println("PRIVATE_KEYS_REQUIRE_INDEPENDENT_PROTECTED_CUSTODY")
	return nil
}
