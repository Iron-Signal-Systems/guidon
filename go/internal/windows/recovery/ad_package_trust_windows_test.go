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
)

func TestADPackageProtectedTrust(t *testing.T){
	key,err:=rsa.GenerateKey(rand.Reader,3072)
	if err!=nil{t.Fatal(err)}
	der,err:=x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err!=nil{t.Fatal(err)}
	pub,priv,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{t.Fatal(err)}
	trust:=adPackageTrust{RecipientDER:der,RecipientPin:digest(der),ProducerKey:pub,ProducerPin:digest(pub),
		JobPin:digest([]byte("job authority")),ApprovalPin:digest([]byte("approval authority")),ProfileSHA256:digest([]byte("reviewed profile"))}
	if err:=trust.matchProducer(priv);err!=nil{t.Fatal(err)}
	_,wrong,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{t.Fatal(err)}
	if err:=trust.matchProducer(wrong);err==nil{t.Fatal("untrusted producer accepted")}
	for _,change:=range []func(*adPackageTrust){
		func(t *adPackageTrust){t.RecipientPin=digest([]byte("wrong recipient"))},
		func(t *adPackageTrust){t.JobPin=t.ProducerPin},
		func(t *adPackageTrust){t.ApprovalPin=t.JobPin},
		func(t *adPackageTrust){t.ProfileSHA256=""},
	}{
		bad:=trust;change(&bad)
		if err:=bad.validate();err==nil{t.Fatal("invalid protected trust accepted")}
	}
}
