// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"time"
)

// One-use, operation-bound signing custody. The future authenticated
// ingress supplies transient private material; this type never reads
// a private key from files, registry, arguments or environment variables.
// Clearing Go buffers is best effort, not guaranteed memory erasure.
type adOperationProducer struct {
	key ed25519.PrivateKey
	trust adPackageTrust
	operation,jobSHA256,approvalSHA256 string
	used bool
}

func newADOperationProducer(t adPackageTrust,e ADCaptureSignatureEvidence,key ed25519.PrivateKey)(*adOperationProducer,error){
	if err:=t.matchProducer(key);err!=nil{return nil,err}
	if !nonzeroUUID(e.Job.OperationID,true)||!validDigest(e.JobSHA256)||!validDigest(e.ApprovalSHA256)||
		e.Job.ProfileSHA256!=t.ProfileSHA256||e.Approval.JobSHA256!=e.JobSHA256||
		e.SignatureState!="distinct_signatures_verified_supplied_pins"{
		return nil,fmt.Errorf("producer requires exact verified AD operation binding")
	}
	t.RecipientDER=append([]byte(nil),t.RecipientDER...)
	t.ProducerKey=append(ed25519.PublicKey(nil),t.ProducerKey...)
	return &adOperationProducer{key:append(ed25519.PrivateKey(nil),key...),trust:t,
		operation:e.Job.OperationID,jobSHA256:e.JobSHA256,approvalSHA256:e.ApprovalSHA256},nil
}

func (s *adOperationProducer)close(){
	if s!=nil{clear(s.key);s.key=nil;s.used=true}
}

func (s *adOperationProducer)check(t adPackageTrust,m adRecoveryManifest)error{
	if s==nil||s.used||len(s.key)!=ed25519.PrivateKeySize{return fmt.Errorf("AD producer unavailable or consumed")}
	if err:=t.matchProducer(s.key);err!=nil{return err}
	if t.RecipientPin!=s.trust.RecipientPin||t.ProducerPin!=s.trust.ProducerPin||
		t.JobPin!=s.trust.JobPin||t.ApprovalPin!=s.trust.ApprovalPin||t.ProfileSHA256!=s.trust.ProfileSHA256||
		!bytes.Equal(t.RecipientDER,s.trust.RecipientDER)||!bytes.Equal(t.ProducerKey,s.trust.ProducerKey){
		return fmt.Errorf("protected AD package trust changed")
	}
	if m.OperationID!=s.operation||m.JobSHA256!=s.jobSHA256||m.ApprovalSHA256!=s.approvalSHA256||m.ProfileSHA256!=t.ProfileSHA256{
		return fmt.Errorf("AD producer operation binding mismatch")
	}
	return nil
}

// Consume once, even on refusal. Only the fixed package finalization
// operation can use the key; no generic signing API is exposed.
func (s *adOperationProducer)finish(p *adLocalPackage,t adPackageTrust,signatureID string,now time.Time)(adLocalPublicationEvidence,error){
	if s==nil{return adLocalPublicationEvidence{},fmt.Errorf("AD producer required")}
	defer s.close()
	if p==nil||p.writer==nil{return adLocalPublicationEvidence{},fmt.Errorf("AD local package required")}
	if err:=s.check(t,p.writer.manifest);err!=nil{return adLocalPublicationEvidence{},err}
	if p.operation!=s.operation||p.writer.pin!=t.RecipientPin{return adLocalPublicationEvidence{},fmt.Errorf("AD package recipient or operation differs")}
	return p.finish(s.key,t.ProducerPin,t.JobPin,t.ApprovalPin,signatureID,now)
}

// Future caller must hold the same session's ownership and journal,
// and prove component coverage before using this finalization boundary.
// Re-read trusted configuration rather than accepting pins from ingress.
func (s *adSessionAdmission)finishLocalPackage(p *adLocalPackage,producer *adOperationProducer,signatureID string,now time.Time)(adLocalPublicationEvidence,error){
	if producer==nil{return adLocalPublicationEvidence{},fmt.Errorf("AD operation producer required")}
	defer producer.close()
	if s==nil||s.lock==nil||!s.lock.owned||!s.reserved||!s.journaled{
		return adLocalPublicationEvidence{},fmt.Errorf("AD operation ownership and journal required")
	}
	if p==nil||p.writer==nil||p.writer.manifest.ScopeSHA256!=s.record.ScopeSHA256||
		p.writer.manifest.OperationID!=s.record.OperationID||p.writer.manifest.JobSHA256!=s.record.JobSHA256||
		p.writer.manifest.ApprovalSHA256!=s.record.ApprovalSHA256{
		return adLocalPublicationEvidence{},fmt.Errorf("AD package differs from reserved operation")
	}
	t,err:=loadADPackageTrust(s.worker.SID)
	if err!=nil{return adLocalPublicationEvidence{},err}
	return producer.finish(p,t,signatureID,now)
}
