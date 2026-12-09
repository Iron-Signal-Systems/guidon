// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func TestIssueOneUseLabPolicy(t *testing.T) {
	now:=time.Date(2026,12,9,12,0,0,0,time.UTC)
	r:=LabPolicyRequest{Host:"dc.example.test",DomainGUID:"01234567-89ab-cdef-0123-456789abcdef",
		WorkerSID:"S-1-5-21-1-2-3-1001",Drive:"H:",
		VolumeGUID:`\\?\Volume{11234567-89ab-cdef-0123-456789abcdef}\`,
		PlanSHA256:digest([]byte("reviewed")),MinimumAvailableBytes:64<<30,Lifetime:time.Hour}
	a,err:=IssueOneUseLabCapturePolicy(r,now)
	if err!=nil {t.Fatal(err)}
	p,err:=VerifyPinnedProposedPolicy(a.Payload,a.Signature,ed25519.PublicKey(a.PublicKey),a.KeyPin,now)
	if err!=nil || p.OperationID!=a.OperationID || p.PlanSHA256!=r.PlanSHA256 {t.Fatalf("%+v %v",p,err)}
	b,err:=IssueOneUseLabCapturePolicy(r,now)
	if err!=nil || b.KeyPin==a.KeyPin || b.OperationID==a.OperationID {t.Fatal("authority or operation reused")}
	if _,err:=VerifyPinnedProposedPolicy(a.Payload,a.Signature,ed25519.PublicKey(b.PublicKey),a.KeyPin,now);err==nil {t.Fatal("accepted replacement key")}
	r.Lifetime=25*time.Hour
	if _,err:=IssueOneUseLabCapturePolicy(r,now);err==nil {t.Fatal("accepted excessive lifetime")}
}
