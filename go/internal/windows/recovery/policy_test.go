// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestProposedPolicy(t *testing.T) {
	now:=time.Date(2026,1,1,12,0,0,0,time.UTC)
	p:=CapturePolicy{
		Schema:"guidon.local_capture_policy",SchemaVersion:1,
		OperationID:"019b0000-0000-7000-8000-000000000001",
		Host:"dc.example.test",DomainGUID:"01234567-89ab-cdef-0123-456789abcdef",
		WorkerSID:"S-1-5-21-1-2-3-1001",DestinationDrive:"H:",
		DestinationVolumeGUID:`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`,
		MinimumAvailableBytes:1,PlanSHA256:digest([]byte("plan")),IssuedAt:"2026-01-01T11:00:00Z",
		ExpiresAt:"2026-01-01T13:00:00Z",Operation:"windows_bmr_system_state_copy",
	}
	payload,_:=json.Marshal(p)
	key,priv,err:=ed25519.GenerateKey(nil)
	if err!=nil {t.Fatal(err)}
	s:=policySignature{Schema:"guidon.signature",SchemaVersion:1,
		SignatureID:"019b0000-0000-7000-8000-000000000002",
		Purpose:policyPurpose,Algorithm:"ed25519",SigningKeyID:digest(key),
		PayloadSHA256:digest(payload),CreatedAt:p.IssuedAt}
	s.Signature=hex.EncodeToString(ed25519.Sign(priv,s.statement()))
	sig,_:=json.Marshal(s)
	if _,err:=VerifyProposedCapturePolicy(payload,sig,key,now);err!=nil {t.Fatal(err)}
	for _,bad:=range [][]byte{append([]byte(" "),payload...),append([]byte(`{"schema":"duplicate",`),payload[1:]...),append([]byte{0xef,0xbb,0xbf},payload...)} {
		if _,err:=VerifyProposedCapturePolicy(bad,sig,key,now);err==nil {t.Fatal("accepted modified payload")}
	}
	if _,err:=VerifyProposedCapturePolicy(payload,sig,key,now.Add(time.Hour));err==nil {t.Fatal("accepted expired policy")}
	other,_,_:=ed25519.GenerateKey(nil)
	if _,err:=VerifyProposedCapturePolicy(payload,sig,other,now);err==nil {t.Fatal("accepted wrong key")}
	s.Purpose="GUIDON:RECOVERY-JOB:V1"
	s.Signature=hex.EncodeToString(ed25519.Sign(priv,s.statement()))
	sig,_=json.Marshal(s)
	if _,err:=VerifyProposedCapturePolicy(payload,sig,key,now);err==nil {t.Fatal("accepted another signature purpose")}
	b:=PreflightBinding{DomainGUID:p.DomainGUID,VolumeGUID:p.DestinationVolumeGUID,Drive:p.DestinationDrive,Minimum:p.MinimumAvailableBytes,PlanSHA256:p.PlanSHA256}
	if err:=matchPreflight(p,p.Host,p.WorkerSID,b);err!=nil {t.Fatal(err)}
	b.Drive="G:"
	if err:=matchPreflight(p,p.Host,p.WorkerSID,b);err==nil {t.Fatal("accepted changed target")}
}
