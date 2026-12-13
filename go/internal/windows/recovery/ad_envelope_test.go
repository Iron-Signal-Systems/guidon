// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"
)

func TestADEnvelopeRoundTripAndRefusal(t *testing.T){
	key,err:=rsa.GenerateKey(rand.Reader,3072)
	if err!=nil{t.Fatal(err)}
	der,err:=x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err!=nil{t.Fatal(err)}
	pin,binding:=digest(der),digest([]byte("operation binding"))
	plain:=bytes.Repeat([]byte("synthetic AD material"),30000)
	var dst bytes.Buffer
	w,err:=newADEnvelopeWriter(&dst,der,pin,binding,uint64(len(plain)))
	if err!=nil{t.Fatal(err)}
	for start:=0;start<len(plain);start+=8191{
		end:=min(start+8191,len(plain))
		if n,err:=w.Write(plain[start:end]);err!=nil||n!=end-start{t.Fatalf("write %d %v",n,err)}
	}
	e,err:=w.finish()
	if err!=nil||e.PlaintextSHA256!=digest(plain)||e.PlaintextBytes!=uint64(len(plain)){t.Fatalf("finish %+v %v",e,err)}
	raw:=dst.Bytes()
	got,err:=verifyADEnvelope(bytes.NewReader(raw),key,pin,binding,uint64(len(plain)))
	if err!=nil||got.PlaintextSHA256!=e.PlaintextSHA256||got.PlaintextBytes!=e.PlaintextBytes{t.Fatalf("verify %+v %v",got,err)}
	for _,tc:=range []struct{name string;raw []byte;pin,binding string}{
		{"truncated",raw[:len(raw)-1],pin,binding},
		{"trailing",append(append([]byte{},raw...),0),pin,binding},
		{"wrong binding",raw,pin,digest([]byte("different"))},
		{"wrong pin",raw,digest([]byte("different")),binding},
	}{
		t.Run(tc.name,func(t *testing.T){if _,err:=verifyADEnvelope(bytes.NewReader(tc.raw),key,tc.pin,tc.binding,uint64(len(plain)));err==nil{t.Fatal("invalid envelope accepted")}})
	}
	bad:=append([]byte{},raw...)
	bad[adEnvelopeHeaderBytes+key.Size()+10]^=1
	if _,err:=verifyADEnvelope(bytes.NewReader(bad),key,pin,binding,uint64(len(plain)));err==nil{t.Fatal("ciphertext tampering accepted")}
	// A partial write cannot be completed by retrying or closing the sink.
	dst.Reset()
	w,err=newADEnvelopeWriter(&dst,der,pin,binding,1)
	if err!=nil{t.Fatal(err)}
	if _,err:=w.Write([]byte("too large"));err==nil{t.Fatal("byte budget ignored")}
	if _,err:=w.finish();err==nil{t.Fatal("failed writer completed")}
	if _,err:=verifyADEnvelope(bytes.NewReader(dst.Bytes()),key,pin,binding,1);err==nil{t.Fatal("incomplete envelope accepted")}
}
