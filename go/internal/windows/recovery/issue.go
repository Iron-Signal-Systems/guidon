// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// LabPolicyRequest binds one explicitly reviewed standalone capture plan.
// The one-use lab authority does not support unattended issuance or rotation.
type LabPolicyRequest struct {
	Host, DomainGUID, WorkerSID, Drive, VolumeGUID, PlanSHA256 string
	MinimumAvailableBytes uint64
	Lifetime time.Duration
}

type LabPolicyArtifacts struct {
	Payload []byte
	Signature []byte
	PublicKey []byte
	KeyPin string
	OperationID string
}

func uuid7(now time.Time) (string,error) {
	var b [16]byte
	ms:=now.UnixMilli()
	if ms<0 || ms>=1<<48 {return "",fmt.Errorf("UUID timestamp outside range")}
	if _,err:=rand.Read(b[:]);err!=nil {return "",err}
	for i:=5;i>=0;i-- {b[i]=byte(ms);ms>>=8}
	b[6]=(b[6]&15)|0x70
	b[8]=(b[8]&63)|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x",b[:4],b[4:6],b[6:8],b[8:10],b[10:]),nil
}

// IssueOneUseLabCapturePolicy generates a dedicated ephemeral authority and
// signs exactly one typed policy. No private key is returned or persisted.
// The proposed policy remains unapproved for execution.
func IssueOneUseLabCapturePolicy(r LabPolicyRequest,now time.Time) (LabPolicyArtifacts,error) {
	var a LabPolicyArtifacts
	now=now.UTC()
	if r.Lifetime<=0 || r.Lifetime>24*time.Hour {return a,fmt.Errorf("invalid policy lifetime")}
	id,err:=uuid7(now)
	if err!=nil {return a,err}
	sigID,err:=uuid7(now)
	if err!=nil {return a,err}
	g,err:=guidRoot(r.VolumeGUID)
	if err!=nil || len(r.VolumeGUID)!=49 {return a,fmt.Errorf("invalid destination volume root")}
	p:=CapturePolicy{Schema:"guidon.local_capture_policy",SchemaVersion:1,
		OperationID:id,Host:strings.ToLower(r.Host),DomainGUID:strings.ToLower(r.DomainGUID),
		WorkerSID:r.WorkerSID,DestinationDrive:r.Drive,DestinationVolumeGUID:g,
		MinimumAvailableBytes:r.MinimumAvailableBytes,IssuedAt:now.Format(time.RFC3339Nano),
		ExpiresAt:now.Add(r.Lifetime).Format(time.RFC3339Nano),Operation:"windows_bmr_system_state_copy",
		PlanSHA256:r.PlanSHA256}
	if err:=p.validate(now);err!=nil {return a,err}
	payload,err:=json.Marshal(p)
	if err!=nil {return a,err}
	pub,priv,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil {return a,err}
	defer clear(priv) // Best effort; no guarantee about runtime/OS copies.
	s:=policySignature{Schema:"guidon.signature",SchemaVersion:1,SignatureID:sigID,
		Purpose:policyPurpose,Algorithm:"ed25519",SigningKeyID:digest(pub),
		PayloadSHA256:digest(payload),CreatedAt:p.IssuedAt}
	s.Signature=hex.EncodeToString(ed25519.Sign(priv,s.statement()))
	signature,err:=json.Marshal(s)
	if err!=nil {return a,err}
	if _,err:=VerifyPinnedProposedPolicy(payload,signature,pub,s.SigningKeyID,now);err!=nil {
		return a,fmt.Errorf("issued policy self-verification: %w",err)
	}
	return LabPolicyArtifacts{payload,signature,pub,s.SigningKeyID,id},nil
}
