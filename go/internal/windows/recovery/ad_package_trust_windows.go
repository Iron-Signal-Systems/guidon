// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"syscall"
)

// Only public key material and independently reviewed pins are loaded
// from protected HKLM. No recipient or producer private key is persisted
// by this profile. Producer private material requires separate custody
// and authenticated transient delivery before the worker is enabled.
type adPackageTrust struct {
	RecipientDER []byte
	RecipientPin string
	ProducerKey ed25519.PublicKey
	ProducerPin string
	JobPin string
	ApprovalPin string
	ProfileSHA256 string
}

func (t adPackageTrust)validate()error{
	if _,err:=adEnvelopeRecipient(t.RecipientDER,t.RecipientPin);err!=nil{return err}
	if len(t.ProducerKey)!=ed25519.PublicKeySize||digest(t.ProducerKey)!=t.ProducerPin||bytes.Equal(t.ProducerKey,make([]byte,32)){
		return fmt.Errorf("invalid AD package producer public key or pin")
	}
	seen:=map[string]bool{}
	for _,pin:=range []string{t.RecipientPin,t.ProducerPin,t.JobPin,t.ApprovalPin}{
		if !validDigest(pin)||seen[pin]{return fmt.Errorf("distinct AD recovery and authority key pins required")}
		seen[pin]=true
	}
	if !validDigest(t.ProfileSHA256){return fmt.Errorf("invalid reviewed AD profile digest")}
	return nil
}

// Check the exact private key supplied by a future authenticated,
// purpose-specific producer signer ingress. Never accept a new pin from
// that ingress and never use the key to sign an arbitrary message.
func (t adPackageTrust)matchProducer(private ed25519.PrivateKey)error{
	if err:=t.validate();err!=nil{return err}
	if len(private)!=ed25519.PrivateKeySize{return fmt.Errorf("invalid transient AD producer key")}
	if !bytes.Equal(ed25519.NewKeyFromSeed(private.Seed()),private)||
		!private.Public().(ed25519.PublicKey).Equal(t.ProducerKey){
		return fmt.Errorf("AD producer key differs from protected public identity")
	}
	return nil
}

func readADRecipientDER(k syscall.Handle)([]byte,error){
	n,_:=syscall.UTF16PtrFromString("RecoveryRecipientDER")
	var kind,size uint32
	if err:=syscall.RegQueryValueEx(k,n,nil,&kind,nil,&size);err!=nil{return nil,err}
	if kind!=syscall.REG_BINARY||size==0||size>4096{return nil,fmt.Errorf("invalid recovery recipient registry value")}
	return readRegistryBinary(k,"RecoveryRecipientDER",size)
}

func loadADPackageTrust(sid string)(out adPackageTrust,err error){
	if err:=canonicalSID(sid);err!=nil{return out,err}
	k,err:=openProtectedRegistry(adCaptureTrustRegistry,trustSDDL(sid),syscall.KEY_QUERY_VALUE)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,syscall.RegCloseKey(k))}()
	out.RecipientDER,err=readADRecipientDER(k)
	if err!=nil{return out,err}
	producer,err:=readRegistryBinary(k,"ProducerPublicKey",ed25519.PublicKeySize)
	if err!=nil{return out,err}
	out.ProducerKey=ed25519.PublicKey(producer)
	for _,item:=range []struct{name string;dst *string}{
		{"RecoveryRecipientPin",&out.RecipientPin},{"ProducerKeyPin",&out.ProducerPin},
		{"JobKeyPin",&out.JobPin},{"ApprovalKeyPin",&out.ApprovalPin},{"ReviewedProfileSHA256",&out.ProfileSHA256},
	}{
		b,err:=readRegistryBinary(k,item.name,71)
		if err!=nil{return out,err}
		*item.dst=string(b)
	}
	// Verify both authority key bytes and pins from the same protected
	// open key; a pin alone must not hide inconsistent provisioning.
	for _,item:=range []struct{name,pin string}{{"JobPublicKey",out.JobPin},{"ApprovalPublicKey",out.ApprovalPin}}{
		b,err:=readRegistryBinary(k,item.name,ed25519.PublicKeySize)
		if err!=nil{return out,err}
		if digest(b)!=item.pin||bytes.Equal(b,make([]byte,32)){return out,fmt.Errorf("invalid AD authority key: %s",item.name)}
	}
	return out,out.validate()
}
