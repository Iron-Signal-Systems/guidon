// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"io"
	"testing"
	"time"
)

func TestADIntegratedPackageRoundTrip(t *testing.T){
	key,err:=rsa.GenerateKey(rand.Reader,3072)
	if err!=nil{t.Fatal(err)}
	der,err:=x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err!=nil{t.Fatal(err)}
	pub,priv,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{t.Fatal(err)}
	pin,producer:=digest(der),digest(pub)
	m:=testADRecoveryManifest()
	m.Entries=nil
	m.DataBytes=0
	m.DataSHA256=""
	var data,manifest bytes.Buffer
	w,err:=newADPackageWriter(&data,m,der,pin,1<<22)
	if err!=nil{t.Fatal(err)}
	content:=bytes.Repeat([]byte("synthetic directory database"),20000)
	source:=testADRecoveryManifest().Entries[0].Source
	if err:=w.add("file",source,func(dst io.Writer)(adManifestEntry,error){
		if err:=adEnvelopeWrite(dst,content);err!=nil{return adManifestEntry{},err}
		return adManifestEntry{Kind:"file",Source:source,FileID:1,LinkCount:1,Attributes:32,Declarations:[]uint32{0}},nil
	});err!=nil{t.Fatal(err)}
	if err:=w.addMetadata("requester_xml","requester_xml",[]byte("<synthetic/>"));err!=nil{t.Fatal(err)}
	now:=time.Date(2026,12,13,16,0,0,0,time.UTC)
	receipt,sig,err:=w.finish(&manifest,priv,producer,digest([]byte("job pin")),digest([]byte("approval pin")),"019b0000-0000-7000-8000-000000000002",now)
	if err!=nil{t.Fatal(err)}
	verify:=func(d,m []byte)(adPackageVerification,error){
		return verifyADPackage(bytes.NewReader(d),bytes.NewReader(m),receipt,sig,pub,producer,digest(receipt),key,now)
	}
	out,err:=verify(data.Bytes(),manifest.Bytes())
	if err!=nil||out.EntryCount!=2||out.PlaintextBytes!=uint64(len(content)+len("<synthetic/>"))||
		out.State!="package_bytes_verified_coverage_unverified"{t.Fatalf("package %+v %v",out,err)}
	if _,err:=verify(manifest.Bytes(),data.Bytes());err==nil{t.Fatal("swapped envelopes accepted")}
	if _,err:=verify(data.Bytes()[:data.Len()-1],manifest.Bytes());err==nil{t.Fatal("truncated data accepted")}
	bad:=append([]byte{},manifest.Bytes()...)
	bad[len(bad)-3]^=1
	if _,err:=verify(data.Bytes(),bad);err==nil{t.Fatal("tampered manifest accepted")}
	// Per-entry verification must not rely solely on the data-wide digest.
	v:=adEntryVerifier{entries:[]adManifestEntry{{Length:4,SHA256:digest([]byte("good"))}}}
	if err:=v.consume([]byte("bad!"));err==nil{t.Fatal("incorrect individual entry accepted")}
}

func TestADPackageWriterFailurePoisons(t *testing.T){
	key,err:=rsa.GenerateKey(rand.Reader,3072)
	if err!=nil{t.Fatal(err)}
	der,err:=x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err!=nil{t.Fatal(err)}
	m:=testADRecoveryManifest()
	m.Entries=nil;m.DataBytes=0;m.DataSHA256=""
	var data,manifest bytes.Buffer
	w,err:=newADPackageWriter(&data,m,der,digest(der),1024)
	if err!=nil{t.Fatal(err)}
	err=w.add("requester_xml","requester_xml",func(dst io.Writer)(adManifestEntry,error){
		_,_=dst.Write([]byte("partial"))
		return adManifestEntry{},fmt.Errorf("injected capture failure")
	})
	if err==nil||!w.failed{t.Fatal("capture failure did not poison writer")}
	if err:=w.addMetadata("requester_xml","requester_xml",[]byte("retry"));err==nil{t.Fatal("failed writer reused")}
	if p,s,err:=w.finish(&manifest,nil,"","","","",time.Now());err==nil||p!=nil||s!=nil||manifest.Len()!=0{
		t.Fatal("failed package finalized")
	}
}
