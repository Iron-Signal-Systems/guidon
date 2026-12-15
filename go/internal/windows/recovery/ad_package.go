// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"time"
)

// Bind the exact operation, signed input digests, snapshot set and recipient
// to the package before producing any bytes. The operation/job digest also
// commits to the destination identity in the signed job.
func adPackageBinding(m adRecoveryManifest,recipient string)(string,error){
	if m.Schema!=adManifestSchema||!nonzeroUUID(m.OperationID,true)||!nonzeroUUID(m.SnapshotSetID,false){
		return "",fmt.Errorf("invalid AD package identity")
	}
	for _,d:=range []string{m.JobSHA256,m.ApprovalSHA256,m.ProfileSHA256,m.ScopeSHA256,recipient}{
		if !validDigest(d){return "",fmt.Errorf("invalid AD package identity digest")}
	}
	b,err:=json.Marshal(struct{
		Purpose,Operation,Job,Approval,Profile,Scope,SnapshotSet,Recipient string
	}{"GUIDON:LOCAL-AD-PACKAGE-BINDING:V1",m.OperationID,m.JobSHA256,m.ApprovalSHA256,m.ProfileSHA256,m.ScopeSHA256,m.SnapshotSetID,recipient})
	if err!=nil{return "",err}
	return digest(b),nil
}

type adByteEvidence struct {
	h hash.Hash
	n uint64
}

func newADByteEvidence()*adByteEvidence{return &adByteEvidence{h:sha256.New()}}
func (e *adByteEvidence)Write(p []byte)(int,error){
	if uint64(len(p))>^uint64(0)-e.n{return 0,fmt.Errorf("byte evidence overflow")}
	n,err:=e.h.Write(p)
	e.n+=uint64(n)
	return n,err
}
func (e *adByteEvidence)digest()string{return fmt.Sprintf("sha256:%x",e.h.Sum(nil))}

type adPackageWriter struct{
	data *adEnvelopeWriter
	cipher *adByteEvidence
	manifest adRecoveryManifest
	recipientDER []byte
	pin,binding string
	seen map[string]bool
	failed,finished bool
}

func newADPackageWriter(dst io.Writer,identity adRecoveryManifest,recipientDER []byte,pin string,limit uint64)(*adPackageWriter,error){
	if dst==nil||len(identity.Entries)!=0||identity.DataBytes!=0||identity.DataSHA256!=""{
		return nil,fmt.Errorf("AD package requires empty identity and destination")
	}
	binding,err:=adPackageBinding(identity,pin)
	if err!=nil{return nil,err}
	db,err:=adPackageEnvelopeBinding(binding,"data")
	if err!=nil{return nil,err}
	cipher:=newADByteEvidence()
	data,err:=newADEnvelopeWriter(io.MultiWriter(dst,cipher),recipientDER,pin,db,limit)
	if err!=nil{return nil,err}
	return &adPackageWriter{data:data,cipher:cipher,manifest:identity,recipientDER:append([]byte(nil),recipientDER...),pin:pin,binding:binding,seen:map[string]bool{}},nil
}

func (w *adPackageWriter)abort(){
	w.failed=true
	if w.data!=nil{w.data.abort()}
}

// add streams one reviewed object through the envelope and an independent
// per-object hash. The producer returns native metadata, never offsets or
// byte accounting trusted from outside this writer. Any failure poisons
// the package. This is a single synchronous caller, not a concurrent API.
func (w *adPackageWriter)add(kind,source string,produce func(io.Writer)(adManifestEntry,error))(err error){
	if w.failed||w.finished{return fmt.Errorf("AD package not writable")}
	defer func(){if err!=nil{w.abort()}}()
	if produce==nil||w.seen[source]||len(w.manifest.Entries)>=adManifestMaxEntries{
		return fmt.Errorf("invalid or repeated AD package entry")
	}
	evidence:=newADByteEvidence()
	entry,err:=produce(io.MultiWriter(w.data,evidence))
	if err!=nil{return err}
	if entry.Kind!=kind||entry.Source!=source||entry.Offset!=0||entry.Length!=0||entry.SHA256!=""||evidence.n==0{
		return fmt.Errorf("AD package entry producer identity mismatch")
	}
	entry.Offset=w.manifest.DataBytes
	entry.Length=evidence.n
	entry.SHA256=evidence.digest()
	// Validate this entry in isolation before committing the manifest row.
	// Full contiguous range accounting is checked again at finish.
	probe:=w.manifest
	single:=entry
	single.Offset=0
	probe.Entries=[]adManifestEntry{single}
	probe.DataBytes=single.Length
	probe.DataSHA256=single.SHA256
	if err:=probe.validate();err!=nil{return err}
	w.manifest.Entries=append(w.manifest.Entries,entry)
	w.manifest.DataBytes+=entry.Length
	w.seen[source]=true
	return nil
}

func (w *adPackageWriter)addMetadata(kind,source string,content []byte)error{
	return w.add(kind,source,func(dst io.Writer)(adManifestEntry,error){
		if kind!="requester_xml"&&kind!="candidate_requester_xml"&&kind!="writer_xml"&&kind!="directory_services"&&kind!="snapshot_inventory"&&kind!="capture_coverage"{
			return adManifestEntry{},fmt.Errorf("invalid logical AD metadata kind")
		}
		if len(content)==0||len(content)>adManifestMaxBytes{return adManifestEntry{},fmt.Errorf("invalid AD metadata size")}
		if err:=adEnvelopeWrite(dst,content);err!=nil{return adManifestEntry{},err}
		return adManifestEntry{Kind:kind,Source:source},nil
	})
}

// Finish creates the manifest envelope and signs the two exact ciphertext
// identities. It returns receipt bytes only after all writes succeed.
// Distinct supplied authority pins are mandatory, but real key provisioning
// and key custody are still outside this internal primitive.
func (w *adPackageWriter)finish(manifestDst io.Writer,signer ed25519.PrivateKey,producerPin,jobPin,approvalPin,signatureID string,now time.Time)(receipt,signature []byte,err error){
	if w.failed||w.finished{return nil,nil,fmt.Errorf("AD package cannot finish")}
	defer func(){if err!=nil{w.abort()}}()
	if manifestDst==nil||!validDigest(jobPin)||!validDigest(approvalPin)||!validDigest(producerPin)||
		jobPin==approvalPin||producerPin==jobPin||producerPin==approvalPin{
		return nil,nil,fmt.Errorf("distinct AD producer and authority pins required")
	}
	data,err:=w.data.finish()
	if err!=nil{return nil,nil,err}
	if data.PlaintextBytes!=w.manifest.DataBytes{return nil,nil,fmt.Errorf("AD data accounting mismatch")}
	w.manifest.DataSHA256=data.PlaintextSHA256
	b,err:=encodeADManifest(w.manifest)
	if err!=nil{return nil,nil,err}
	defer clear(b)
	mb,err:=adPackageEnvelopeBinding(w.binding,"manifest")
	if err!=nil{return nil,nil,err}
	cipher:=newADByteEvidence()
	enc,err:=newADEnvelopeWriter(io.MultiWriter(manifestDst,cipher),w.recipientDER,w.pin,mb,adManifestMaxBytes)
	if err!=nil{return nil,nil,err}
	defer func(){if err!=nil{enc.abort()}}()
	if err:=adEnvelopeWrite(enc,b);err!=nil{return nil,nil,err}
	if _,err:=enc.finish();err!=nil{return nil,nil,err}
	r:=adPackageReceipt{Schema:adReceiptSchema,OperationID:w.manifest.OperationID,BindingSHA256:w.binding,
		RecipientPin:w.pin,EncryptionProfile:adEnvelopeProfile,DataCipherSHA256:w.cipher.digest(),DataCipherBytes:w.cipher.n,
		ManifestCipherSHA256:cipher.digest(),ManifestCipherBytes:cipher.n,CreatedAt:now.UTC().Format(time.RFC3339Nano),
		State:"encrypted_package_candidate_coverage_unverified"}
	receipt,signature,err=signADPackageReceipt(r,signatureID,signer,producerPin)
	if err!=nil{return nil,nil,err}
	w.finished=true
	return receipt,signature,nil
}

// Verify plaintext entry ranges as authenticated frames arrive. No entry
// is extracted. A range may span any number of encryption frames.
type adEntryVerifier struct{
	entries []adManifestEntry
	index int
	remaining uint64
	evidence *adByteEvidence
	observe func(adManifestEntry, []byte)error
}
func (v *adEntryVerifier)consume(p []byte)error{
	for len(p)>0{
		if v.index>=len(v.entries){return fmt.Errorf("unaccounted AD package data")}
		if v.evidence==nil{
			v.remaining=v.entries[v.index].Length
			v.evidence=newADByteEvidence()
		}
		take:=uint64(len(p))
		if take>v.remaining{take=v.remaining}
		if _,err:=v.evidence.Write(p[:int(take)]);err!=nil{return err}
		// Internal observer may retain bounded logical metadata only.
		// Its results are not trusted or returned until the entire package
		// has authenticated and all entry digests have matched.
		if v.observe!=nil{if err:=v.observe(v.entries[v.index],p[:int(take)]);err!=nil{return err}}
		v.remaining-=take
		p=p[int(take):]
		if v.remaining==0{
			entry:=v.entries[v.index]
			if v.evidence.n!=entry.Length||v.evidence.digest()!=entry.SHA256{
				return fmt.Errorf("AD manifest entry %d digest mismatch",v.index)
			}
			v.index++
			v.evidence=nil
		}
	}
	return nil
}

type adPackageVerification struct{
	OperationID string
	ReceiptSHA256 string
	EntryCount int
	PlaintextBytes uint64
	State string
}

// The receipt pin/digest are independently supplied. Each ciphertext is
// hashed during the same read that authenticates its frames. Only the
// bounded manifest is accumulated in memory; object data is streamed.
// Success is byte-integrity evidence, not coverage, durability, restore
// eligibility, or approval to use the recovery set.
func verifyADPackage(dataSrc,manifestSrc io.Reader,receipt,signature []byte,producer ed25519.PublicKey,producerPin,expectedReceipt string,recipient *rsa.PrivateKey,now time.Time)(out adPackageVerification,err error){
	return verifyADPackageWithMetadata(dataSrc,manifestSrc,receipt,signature,producer,producerPin,expectedReceipt,recipient,now,nil,nil)
}

// The optional internal observer sees authenticated frame fragments;
// the final callback runs only after complete byte and range validation.
func verifyADPackageWithMetadata(dataSrc,manifestSrc io.Reader,receipt,signature []byte,producer ed25519.PublicKey,producerPin,expectedReceipt string,recipient *rsa.PrivateKey,now time.Time,observe func(adManifestEntry,[]byte)error,finish func(adRecoveryManifest)error)(out adPackageVerification,err error){
	if dataSrc==nil||manifestSrc==nil{return out,fmt.Errorf("AD package readers required")}
	r,err:=verifyADPackageReceipt(receipt,signature,producer,producerPin,expectedReceipt,now)
	if err!=nil{return out,err}
	db,err:=adPackageEnvelopeBinding(r.BindingSHA256,"data")
	if err!=nil{return out,err}
	mb,err:=adPackageEnvelopeBinding(r.BindingSHA256,"manifest")
	if err!=nil{return out,err}
	var b bytes.Buffer
	defer func(){clear(b.Bytes())}()
	mCipher:=newADByteEvidence()
	manifestEvidence,err:=inspectADEnvelope(io.TeeReader(manifestSrc,mCipher),recipient,r.RecipientPin,mb,adManifestMaxBytes,func(p []byte)error{
		return adEnvelopeWrite(&b,p)
	})
	if err!=nil{return out,err}
	if mCipher.n!=r.ManifestCipherBytes||mCipher.digest()!=r.ManifestCipherSHA256{return out,fmt.Errorf("AD manifest ciphertext mismatch")}
	m,err:=decodeADManifest(b.Bytes())
	if err!=nil{return out,err}
	binding,err:=adPackageBinding(m,r.RecipientPin)
	if err!=nil||binding!=r.BindingSHA256||m.OperationID!=r.OperationID{return out,fmt.Errorf("AD package operation binding mismatch")}
	v:=adEntryVerifier{entries:m.Entries,observe:observe}
	dCipher:=newADByteEvidence()
	dataEvidence,err:=inspectADEnvelope(io.TeeReader(dataSrc,dCipher),recipient,r.RecipientPin,db,m.DataBytes,v.consume)
	if err!=nil{return out,err}
	if dCipher.n!=r.DataCipherBytes||dCipher.digest()!=r.DataCipherSHA256{return out,fmt.Errorf("AD data ciphertext mismatch")}
	if v.index!=len(m.Entries)||v.remaining!=0{return out,fmt.Errorf("incomplete AD package entry verification")}
	if err:=matchADPackageEnvelopeEvidence(r,m,b.Bytes(),dataEvidence,manifestEvidence);err!=nil{return out,err}
	if finish!=nil{if err:=finish(m);err!=nil{return out,err}}
	return adPackageVerification{r.OperationID,expectedReceipt,len(m.Entries),m.DataBytes,"package_bytes_verified_coverage_unverified"},nil
}
