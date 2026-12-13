// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"time"
)

func TestADLocalCandidatePublication(t *testing.T){
	root:=t.TempDir()
	key,err:=rsa.GenerateKey(rand.Reader,3072)
	if err!=nil{t.Fatal(err)}
	der,err:=x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err!=nil{t.Fatal(err)}
	pub,priv,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{t.Fatal(err)}
	m:=testADRecoveryManifest()
	m.Entries=nil;m.DataBytes=0;m.DataSHA256=""
	p,err:=createADLocalPackageAt(root,m,der,digest(der),1<<20)
	if err!=nil{t.Fatal(err)}
	defer p.close()
	if err:=p.writer.addMetadata("requester_xml","requester_xml",[]byte("<synthetic/>"));err!=nil{t.Fatal(err)}
	if _,err:=os.Stat(adJoinNative(p.path,adLocalCommitName));!os.IsNotExist(err){t.Fatal("commit marker before completion")}
	now:=time.Date(2026,12,13,17,0,0,0,time.UTC)
	out,err:=p.finish(priv,digest(pub),digest([]byte("job")),digest([]byte("approval")),"019b0000-0000-7000-8000-000000000002",now)
	if err!=nil||out.State!="candidate_files_flushed_volume_durability_unverified"{t.Fatalf("publication %+v %v",out,err)}
	if err:=p.close();err!=nil{t.Fatal(err)}
	read:=func(name string)[]byte{
		b,err:=os.ReadFile(adJoinNative(p.path,name))
		if err!=nil{t.Fatal(err)}
		return b
	}
	receipt,sig,commit:=read(adLocalReceiptName),read(adLocalSignatureName),read(adLocalCommitName)
	if _,err:=decodeADLocalCommit(commit,m.OperationID,digest(receipt),digest(sig));err!=nil{t.Fatal(err)}
	if digest(commit)!=out.CommitSHA256{t.Fatal("commit readback digest mismatch")}
	observed,err:=reconcileADLocalCandidateAt(root,m.OperationID,out.ReceiptSHA256,out.CommitSHA256,pub,digest(pub),now)
	if err!=nil||observed.State!="candidate_ciphertext_reconciled_coverage_unverified"||observed.VolumeFlushState!="not_performed"{t.Fatalf("reconcile %+v %v",observed,err)}
	called:=false
	observed,err=inspectADLocalCandidateAt(root,m.OperationID,out.ReceiptSHA256,out.CommitSHA256,pub,digest(pub),now,func()error{called=true;return errors.New("injected flush failure")})
	if err==nil||!called||observed.State!="local_candidate_held"||observed.VolumeFlushState!="attempted_not_established"{t.Fatalf("flush failure %+v %v",observed,err)}
	if _,err:=reconcileADLocalCandidateAt(root,m.OperationID,out.ReceiptSHA256,digest([]byte("wrong")),pub,digest(pub),now);err==nil{t.Fatal("wrong expected commit accepted")}
	d,err:=os.Open(adJoinNative(p.path,adLocalDataName))
	if err!=nil{t.Fatal(err)}
	defer d.Close()
	manifest,err:=os.Open(adJoinNative(p.path,adLocalManifestName))
	if err!=nil{t.Fatal(err)}
	defer manifest.Close()
	v,err:=verifyADPackage(d,manifest,receipt,sig,pub,digest(pub),out.ReceiptSHA256,key,now)
	if err!=nil||v.EntryCount!=1{t.Fatalf("disk package verification %+v %v",v,err)}
	if again,err:=createADLocalPackageAt(root,m,der,digest(der),1<<20);err==nil{again.close();t.Fatal("existing operation overwritten")}
	if digest(read(adLocalCommitName))!=out.CommitSHA256{t.Fatal("original commit changed")}
	if err:=d.Close();err!=nil{t.Fatal(err)}
	if err:=manifest.Close();err!=nil{t.Fatal(err)}
	bad:=read(adLocalDataName)
	bad[len(bad)-1]^=1
	if err:=os.WriteFile(adJoinNative(p.path,adLocalDataName),bad,0600);err!=nil{t.Fatal(err)}
	called=false
	if observed,err:=inspectADLocalCandidateAt(root,m.OperationID,out.ReceiptSHA256,out.CommitSHA256,pub,digest(pub),now,func()error{called=true;return nil});err==nil||called||observed.State!="local_candidate_held"{t.Fatal("tampered candidate accepted or flushed")}
}

func TestADLocalIncompleteHeld(t *testing.T){
	root:=t.TempDir()
	key,err:=rsa.GenerateKey(rand.Reader,3072)
	if err!=nil{t.Fatal(err)}
	der,err:=x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err!=nil{t.Fatal(err)}
	m:=testADRecoveryManifest()
	m.Entries=nil;m.DataBytes=0;m.DataSHA256=""
	p,err:=createADLocalPackageAt(root,m,der,digest(der),1<<20)
	if err!=nil{t.Fatal(err)}
	if err:=p.close();err!=nil{t.Fatal(err)}
	if _,err:=os.Stat(adJoinNative(p.path,adLocalCommitName));!os.IsNotExist(err){t.Fatal("interrupted operation acquired commit")}
	if again,err:=createADLocalPackageAt(root,m,der,digest(der),1<<20);err==nil{again.close();t.Fatal("interrupted operation reused")}
}
