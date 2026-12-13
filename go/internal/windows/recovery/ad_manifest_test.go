// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func testADRecoveryManifest() adRecoveryManifest {
	d:=digest([]byte("test"))
	return adRecoveryManifest{Schema:adManifestSchema,OperationID:"019b0000-0000-7000-8000-000000000001",
		JobSHA256:d,ApprovalSHA256:d,ProfileSHA256:d,ScopeSHA256:d,
		SnapshotSetID:"11111111-1111-4111-8111-111111111111",DataSHA256:d,DataBytes:51,
		Entries:[]adManifestEntry{
			{Kind:"file",Source:`\\?\Volume{22222222-2222-4222-8222-222222222222}\AD\ntds.dit`,Length:40,SHA256:d,FileID:1,LinkCount:1,Attributes:32,Declarations:[]uint32{0}},
			{Kind:"requester_xml",Source:"requester_xml",Offset:40,Length:11,SHA256:d},
		}}
}

func TestADManifestCanonicalAndRanges(t *testing.T){
	m:=testADRecoveryManifest()
	b,err:=encodeADManifest(m)
	if err!=nil{t.Fatal(err)}
	if _,err:=decodeADManifest(b);err!=nil{t.Fatal(err)}
	if _,err:=decodeADManifest(append([]byte(" "),b...));err==nil{t.Fatal("noncanonical manifest accepted")}
	for _,mutate:=range []func(*adRecoveryManifest){
		func(m *adRecoveryManifest){m.Entries[1].Offset++},
		func(m *adRecoveryManifest){m.Entries[1].Offset--},
		func(m *adRecoveryManifest){m.Entries[1].Length--},
		func(m *adRecoveryManifest){m.Entries[0].Source+=`\..\elsewhere`},
		func(m *adRecoveryManifest){m.Entries[0].Declarations=[]uint32{0,0}},
		func(m *adRecoveryManifest){m.Entries[1].Source=m.Entries[0].Source},
	}{
		bad:=testADRecoveryManifest()
		mutate(&bad)
		if _,err:=encodeADManifest(bad);err==nil{t.Fatal("invalid manifest accepted")}
	}
}

func TestADPackageReceiptBinding(t *testing.T){
	m:=testADRecoveryManifest()
	b,err:=encodeADManifest(m)
	if err!=nil{t.Fatal(err)}
	pub,priv,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{t.Fatal(err)}
	now:=time.Date(2026,12,13,16,0,0,0,time.UTC)
	r:=adPackageReceipt{Schema:adReceiptSchema,OperationID:m.OperationID,BindingSHA256:digest([]byte("binding")),
		RecipientPin:digest([]byte("recipient")),EncryptionProfile:adEnvelopeProfile,
		DataCipherSHA256:digest([]byte("data cipher")),DataCipherBytes:1024,
		ManifestCipherSHA256:digest([]byte("manifest cipher")),ManifestCipherBytes:1024,
		CreatedAt:now.Format(time.RFC3339Nano),State:"encrypted_package_candidate_coverage_unverified"}
	pin:=digest(pub)
	p,s,err:=signADPackageReceipt(r,"019b0000-0000-7000-8000-000000000002",priv,pin)
	if err!=nil{t.Fatal(err)}
	if _,err:=verifyADPackageReceipt(p,s,pub,pin,digest(p),now);err!=nil{t.Fatal(err)}
	if _,err:=verifyADPackageReceipt(p,s,pub,pin,digest([]byte("wrong expected")),now);err==nil{t.Fatal("wrong independent digest accepted")}
	db,_:=adPackageEnvelopeBinding(r.BindingSHA256,"data")
	mb,_:=adPackageEnvelopeBinding(r.BindingSHA256,"manifest")
	data:=adEnvelopeEvidence{adEnvelopeProfile,r.RecipientPin,db,m.DataSHA256,m.DataBytes,"envelope_authenticated_coverage_unverified"}
	manifest:=adEnvelopeEvidence{adEnvelopeProfile,r.RecipientPin,mb,digest(b),uint64(len(b)),data.State}
	if err:=matchADPackageEnvelopeEvidence(r,m,b,data,manifest);err!=nil{t.Fatal(err)}
	manifest.BindingSHA256=db
	if err:=matchADPackageEnvelopeEvidence(r,m,b,data,manifest);err==nil{t.Fatal("swapped envelope binding accepted")}
}
