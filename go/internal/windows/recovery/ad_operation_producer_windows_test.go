// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"
	"time"
)

func TestADOperationProducerOneUse(t *testing.T){
	key,err:=rsa.GenerateKey(rand.Reader,3072)
	if err!=nil{t.Fatal(err)}
	der,err:=x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err!=nil{t.Fatal(err)}
	pub,priv,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{t.Fatal(err)}
	m:=testADRecoveryManifest()
	m.Entries=nil;m.DataBytes=0;m.DataSHA256=""
	trust:=adPackageTrust{RecipientDER:der,RecipientPin:digest(der),ProducerKey:pub,ProducerPin:digest(pub),
		JobPin:digest([]byte("job")),ApprovalPin:digest([]byte("approval")),ProfileSHA256:m.ProfileSHA256}
	e:=ADCaptureSignatureEvidence{Job:ADCaptureJob{OperationID:m.OperationID,ProfileSHA256:m.ProfileSHA256},
		Approval:ADCaptureApproval{JobSHA256:m.JobSHA256},JobSHA256:m.JobSHA256,ApprovalSHA256:m.ApprovalSHA256,
		SignatureState:"distinct_signatures_verified_supplied_pins"}
	s,err:=newADOperationProducer(trust,e,priv)
	if err!=nil{t.Fatal(err)}
	p,err:=createADLocalPackageAt(t.TempDir(),m,der,trust.RecipientPin,1<<20)
	if err!=nil{t.Fatal(err)}
	defer p.close()
	if err:=p.writer.addMetadata("requester_xml","requester_xml",[]byte("<synthetic/>"));err!=nil{t.Fatal(err)}
	bad:=trust;bad.JobPin=digest([]byte("changed job authority"))
	if err:=s.check(bad,m);err==nil{t.Fatal("changed authority accepted")}
	other:=m;other.OperationID="019b0000-0000-7000-8000-000000000004"
	if err:=s.check(trust,other);err==nil{t.Fatal("different operation accepted")}
	now:=time.Date(2026,12,13,17,0,0,0,time.UTC)
	id:="019b0000-0000-7000-8000-000000000003"
	out,err:=s.finish(p,trust,id,now)
	if err!=nil||out.OperationID!=m.OperationID||!s.used||len(s.key)!=0{t.Fatalf("producer finish %+v %v",out,err)}
	if _,err:=s.finish(p,trust,id,now);err==nil{t.Fatal("producer reused")}
	s,err=newADOperationProducer(trust,e,priv)
	if err!=nil{t.Fatal(err)}
	if _,err:=s.finish(nil,trust,id,now);err==nil||!s.used||len(s.key)!=0{t.Fatal("failed producer not consumed")}
}
