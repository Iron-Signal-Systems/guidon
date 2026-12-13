// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	adManifestSchema = "guidon.local_ad_manifest.v1"
	adReceiptSchema = "guidon.local_ad_package_receipt.v1"
	adReceiptPurpose = "GUIDON:LOCAL-AD-PACKAGE-RECEIPT:V1"
	adManifestMaxBytes = 64<<20
	adManifestMaxEntries = 100000
)

// The manifest is confidential. Original paths, file IDs and writer
// metadata never belong in the public signed package receipt.
type adManifestEntry struct {
	Kind string `json:"kind"`
	Source string `json:"source"`
	Offset uint64 `json:"offset"`
	Length uint64 `json:"length"`
	SHA256 string `json:"sha256"`
	VolumeSerial uint32 `json:"volume_serial"`
	FileID uint64 `json:"file_id"`
	LinkCount uint32 `json:"link_count"`
	Attributes uint32 `json:"attributes"`
	CreationFiletime uint64 `json:"creation_filetime"`
	LastAccessFiletime uint64 `json:"last_access_filetime"`
	LastWriteFiletime uint64 `json:"last_write_filetime"`
	SizeBytes uint64 `json:"size_bytes"`
	Declarations []uint32 `json:"declarations"`
}

type adRecoveryManifest struct {
	Schema string `json:"schema"`
	OperationID string `json:"operation_id"`
	JobSHA256 string `json:"job_sha256"`
	ApprovalSHA256 string `json:"approval_sha256"`
	ProfileSHA256 string `json:"profile_sha256"`
	ScopeSHA256 string `json:"scope_sha256"`
	SnapshotSetID string `json:"snapshot_set_id"`
	DataSHA256 string `json:"data_sha256"`
	DataBytes uint64 `json:"data_bytes"`
	Entries []adManifestEntry `json:"entries"`
}

// Validate only format and exact byte-range accounting. A trusted
// same-session inventory must independently establish required entries,
// declarations, link groups, and restore metadata coverage.
func (m adRecoveryManifest) validate() error {
	if m.Schema!=adManifestSchema||!nonzeroUUID(m.OperationID,true)||!nonzeroUUID(m.SnapshotSetID,false)||
		len(m.Entries)==0||len(m.Entries)>adManifestMaxEntries||m.DataBytes==0||m.DataBytes>adEnvelopeMaxBytes{
		return fmt.Errorf("invalid AD manifest identity or bounds")
	}
	for _,d:=range []string{m.JobSHA256,m.ApprovalSHA256,m.ProfileSHA256,m.ScopeSHA256,m.DataSHA256}{
		if !validDigest(d){return fmt.Errorf("invalid AD manifest digest")}
	}
	var offset uint64
	seen:=make(map[string]bool,len(m.Entries))
	for _,e:=range m.Entries{
		if e.Offset!=offset||e.Length==0||e.Length>m.DataBytes-offset||!validDigest(e.SHA256){
			return fmt.Errorf("invalid or noncontiguous AD manifest byte range")
		}
		offset+=e.Length
		if seen[e.Source]{return fmt.Errorf("duplicate AD manifest source")}
		seen[e.Source]=true
		switch e.Kind{
		case "file","directory","reparse":
			if err:=validateADManifestPath(e.Source);err!=nil{return err}
			if e.LinkCount==0||len(e.Declarations)==0||len(e.Declarations)>65536||
				e.Length<adBackupHeaderBytes||e.FileID==0{return fmt.Errorf("missing AD filesystem metadata")}
			for i,d:=range e.Declarations{if d>=65536||(i>0&&d<=e.Declarations[i-1]){return fmt.Errorf("invalid declaration ordering")}}
			reparse:=e.Attributes&0x400!=0
			directory:=e.Attributes&0x10!=0
			if (e.Kind=="reparse")!=reparse||(!reparse&&(e.Kind=="directory")!=directory){
				return fmt.Errorf("AD manifest object kind mismatch")
			}
		case "requester_xml","candidate_requester_xml","writer_xml","directory_services","snapshot_inventory","capture_coverage":
			// Fixed logical names, never a caller-selected filesystem path.
			if e.Kind=="writer_xml"{
				if !strings.HasPrefix(e.Source,"writer/")||!nonzeroUUID(strings.TrimPrefix(e.Source,"writer/"),false){return fmt.Errorf("invalid writer metadata name")}
			}else if e.Source!=e.Kind{return fmt.Errorf("invalid recovery metadata name")}
			if e.VolumeSerial!=0||e.FileID!=0||e.LinkCount!=0||e.Attributes!=0||
				e.CreationFiletime!=0||e.LastAccessFiletime!=0||e.LastWriteFiletime!=0||
				e.SizeBytes!=0||len(e.Declarations)!=0{return fmt.Errorf("unexpected native metadata on logical entry")}
		default:return fmt.Errorf("unknown AD manifest entry kind")
		}
	}
	if offset!=m.DataBytes{return fmt.Errorf("AD manifest does not account for complete data stream")}
	return nil
}

func validateADManifestPath(path string)error{
	g,err:=guidRoot(path)
	if err!=nil||len(path)<=49||len(path)>32760||path[:49]!=g||!utf8.ValidString(path){
		return fmt.Errorf("invalid canonical manifest source path")
	}
	parts:=strings.Split(path[49:],"\\")
	if len(parts)>64{return fmt.Errorf("manifest source depth exceeded")}
	for _,p:=range parts{
		if p==""||p=="."||p==".."||len(p)>1024||strings.ContainsAny(p,"/:*?<>|\"")||
			strings.HasSuffix(p,".")||strings.HasSuffix(p," "){return fmt.Errorf("invalid manifest source segment")}
		for _,r:=range p{if r<32{return fmt.Errorf("control character in source path")}}
	}
	return nil
}

// Exact canonical Go JSON is the draft wire format. Re-encoding rejects
// duplicate or unknown fields, alternate member casing and trailing data.
func encodeADManifest(m adRecoveryManifest)([]byte,error){
	if err:=m.validate();err!=nil{return nil,err}
	b,err:=json.Marshal(m)
	if err!=nil{return nil,err}
	if len(b)>adManifestMaxBytes{return nil,fmt.Errorf("AD manifest byte limit exceeded")}
	return b,nil
}

func decodeADManifest(b []byte)(adRecoveryManifest,error){
	var m adRecoveryManifest
	if len(b)==0||len(b)>adManifestMaxBytes||!utf8.Valid(b){return m,fmt.Errorf("invalid manifest encoding or size")}
	if err:=json.Unmarshal(b,&m);err!=nil{return m,err}
	canonical,err:=encodeADManifest(m)
	if err!=nil{return m,err}
	if !bytes.Equal(canonical,b){return m,fmt.Errorf("noncanonical AD manifest")}
	return m,nil
}

// Public receipt binds exact encrypted byte identities and lengths. It
// contains no source paths, domain name, plaintext job or private key.
// Producer signing is distinct from job, approval and recipient keys.
type adPackageReceipt struct {
	Schema string `json:"schema"`
	OperationID string `json:"operation_id"`
	BindingSHA256 string `json:"binding_sha256"`
	RecipientPin string `json:"recipient_pin"`
	EncryptionProfile string `json:"encryption_profile"`
	DataCipherSHA256 string `json:"data_cipher_sha256"`
	DataCipherBytes uint64 `json:"data_cipher_bytes"`
	ManifestCipherSHA256 string `json:"manifest_cipher_sha256"`
	ManifestCipherBytes uint64 `json:"manifest_cipher_bytes"`
	CreatedAt string `json:"created_at"`
	State string `json:"state"`
}

func (r adPackageReceipt) validate()error{
	if r.Schema!=adReceiptSchema||!nonzeroUUID(r.OperationID,true)||r.EncryptionProfile!=adEnvelopeProfile||
		r.State!="encrypted_package_candidate_coverage_unverified"||
		r.DataCipherBytes<adEnvelopeHeaderBytes||r.DataCipherBytes>adEnvelopeMaxBytes+(1<<30)||
		r.ManifestCipherBytes<adEnvelopeHeaderBytes||r.ManifestCipherBytes>adManifestMaxBytes+(1<<20){
		return fmt.Errorf("invalid AD package receipt")
	}
	for _,d:=range []string{r.BindingSHA256,r.RecipientPin,r.DataCipherSHA256,r.ManifestCipherSHA256}{
		if !validDigest(d){return fmt.Errorf("invalid AD receipt digest")}
	}
	if r.DataCipherSHA256==r.ManifestCipherSHA256{return fmt.Errorf("AD payload and manifest ciphertext identities collide")}
	_,err:=utc(r.CreatedAt)
	return err
}

// Purpose-specific binding differentiates the payload and manifest
// envelopes even when both use the same operation and recipient.
func adPackageEnvelopeBinding(operationBinding,role string)(string,error){
	if !validDigest(operationBinding)||(role!="data"&&role!="manifest"){return "",fmt.Errorf("invalid AD package binding")}
	return digest([]byte("GUIDON:LOCAL-AD-PACKAGE-ENVELOPE:V1\n"+operationBinding+"\n"+role+"\n")),nil
}

func signADPackageReceipt(r adPackageReceipt,signatureID string,signer ed25519.PrivateKey,pin string)([]byte,[]byte,error){
	if err:=r.validate();err!=nil{return nil,nil,err}
	if len(signer)!=ed25519.PrivateKeySize||!nonzeroUUID(signatureID,true)||
		!validDigest(pin)||digest(signer.Public().(ed25519.PublicKey))!=pin{
		return nil,nil,fmt.Errorf("invalid package producer signing identity")
	}
	// Reject inconsistent private/public halves before creating a receipt.
	if !bytes.Equal(ed25519.NewKeyFromSeed(signer.Seed()),signer){return nil,nil,fmt.Errorf("inconsistent producer key")}
	payload,err:=json.Marshal(r)
	if err!=nil{return nil,nil,err}
	s:=policySignature{Schema:"guidon.signature",SchemaVersion:1,SignatureID:signatureID,
		Purpose:adReceiptPurpose,Algorithm:"ed25519",SigningKeyID:pin,
		PayloadSHA256:digest(payload),CreatedAt:r.CreatedAt}
	s.Signature=hex.EncodeToString(ed25519.Sign(signer,s.statement()))
	b,err:=json.Marshal(s)
	if err!=nil{return nil,nil,err}
	return payload,b,nil
}

// Expected receipt digest and producer pin must come from independent
// custody. Verification does not establish filesystem durability,
// authorized capture, manifest completeness or producer key custody.
func verifyADPackageReceipt(payload,signature []byte,producer ed25519.PublicKey,pin,expectedDigest string,now time.Time)(adPackageReceipt,error){
	var r adPackageReceipt
	if !validDigest(expectedDigest)||digest(payload)!=expectedDigest{return r,fmt.Errorf("AD receipt differs from independent expected digest")}
	if err:=flatJSON(payload,&r,"schema","operation_id","binding_sha256","recipient_pin","encryption_profile","data_cipher_sha256","data_cipher_bytes","manifest_cipher_sha256","manifest_cipher_bytes","created_at","state");err!=nil{return r,err}
	if err:=r.validate();err!=nil{return r,err}
	b,err:=json.Marshal(r)
	if err!=nil||!bytes.Equal(b,payload){return r,fmt.Errorf("noncanonical AD receipt")}
	if err:=verifyADCaptureSignature(payload,signature,producer,pin,adReceiptPurpose,r.CreatedAt,now);err!=nil{return r,err}
	return r,nil
}

// This compares separately authenticated envelope evidence with the
// manifest's declared complete data stream. Per-entry verification and
// required-object coverage are independent later checks.
func matchADPackageEnvelopeEvidence(r adPackageReceipt,m adRecoveryManifest,manifestBytes []byte,data,manifest adEnvelopeEvidence)error{
	if err:=r.validate();err!=nil{return err}
	if err:=m.validate();err!=nil{return err}
	canonical,err:=encodeADManifest(m)
	if err!=nil||!bytes.Equal(canonical,manifestBytes)||r.OperationID!=m.OperationID{return fmt.Errorf("AD package manifest binding mismatch")}
	db,err:=adPackageEnvelopeBinding(r.BindingSHA256,"data")
	if err!=nil{return err}
	mb,err:=adPackageEnvelopeBinding(r.BindingSHA256,"manifest")
	if err!=nil{return err}
	if data.State!="envelope_authenticated_coverage_unverified"||manifest.State!=data.State||
		data.Profile!=r.EncryptionProfile||manifest.Profile!=r.EncryptionProfile||
		data.RecipientPin!=r.RecipientPin||manifest.RecipientPin!=r.RecipientPin||
		data.BindingSHA256!=db||manifest.BindingSHA256!=mb||
		data.PlaintextSHA256!=m.DataSHA256||data.PlaintextBytes!=m.DataBytes||
		manifest.PlaintextSHA256!=digest(manifestBytes)||manifest.PlaintextBytes!=uint64(len(manifestBytes)){
		return fmt.Errorf("AD package authenticated envelope evidence mismatch")
	}
	return nil
}
