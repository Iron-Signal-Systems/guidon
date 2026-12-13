// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestADCaptureArtifactVerification(t *testing.T){
	now:=time.Date(2026,12,13,12,0,0,0,time.UTC)
	job:=ADCaptureJob{
		Schema:"guidon.local_ad_capture_job",SchemaVersion:1,
		JobID:"019b0000-0000-7000-8000-000000000001",OperationID:"019b0000-0000-7000-8000-000000000002",
		Nonce:strings.Repeat("ab",32),Operation:adCaptureOperation,Profile:adCaptureProfile,
		ProfileSHA256:digest([]byte("draft profile")),ScopeSHA256:digest([]byte("scope")),
		Host:"dc.example.test",DomainGUID:"01234567-89ab-cdef-0123-456789abcdef",
		DomainSID:"S-1-5-21-1-2-3",WorkerSID:"S-1-5-21-1-2-3-1001",
		DestinationDrive:"H:",DestinationVolumeGUID:`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`,
		DestinationDiskID:"11111111-1111-4111-8111-111111111111",MinimumAvailableBytes:1,
		IssuedAt:"2026-12-13T11:00:00Z",ExpiresAt:"2026-12-13T13:00:00Z",
	}
	jpub,jpriv,err:=ed25519.GenerateKey(nil)
	if err!=nil{t.Fatal(err)}
	apub,apriv,err:=ed25519.GenerateKey(nil)
	if err!=nil{t.Fatal(err)}
	trust:=ADCaptureTrust{JobKey:jpub,JobPin:digest(jpub),ApprovalKey:apub,ApprovalPin:digest(apub)}
	marshal:=func(v any)[]byte{b,err:=json.Marshal(v);if err!=nil{t.Fatal(err)};return b}
	sign:=func(b []byte,purpose,issued string,pub ed25519.PublicKey,priv ed25519.PrivateKey)[]byte{
		s:=policySignature{Schema:"guidon.signature",SchemaVersion:1,
			SignatureID:"019b0000-0000-7000-8000-000000000004",Purpose:purpose,Algorithm:"ed25519",
			SigningKeyID:digest(pub),PayloadSHA256:digest(b),CreatedAt:issued}
		s.Signature=hex.EncodeToString(ed25519.Sign(priv,s.statement()))
		return marshal(s)
	}
	jb:=marshal(job)
	js:=sign(jb,adCaptureJobPurpose,job.IssuedAt,jpub,jpriv)
	approval:=ADCaptureApproval{Schema:"guidon.local_ad_capture_approval",SchemaVersion:1,
		ApprovalID:"019b0000-0000-7000-8000-000000000003",JobID:job.JobID,JobSHA256:digest(jb),Operation:job.Operation,
		Result:"authorized",IssuedAt:"2026-12-13T11:55:00Z",ExpiresAt:"2026-12-13T12:05:00Z"}
	ab:=marshal(approval)
	as:=sign(ab,adCaptureApprovalPurpose,approval.IssuedAt,apub,apriv)
	out,err:=VerifyADCaptureArtifacts(jb,js,ab,as,trust,now)
	if err!=nil||out.AuthorizationState!="not_established"||out.ReplayState!="not_checked"||out.CaptureState!="not_performed"||out.SignatureState!="distinct_signatures_verified_supplied_pins"{
		t.Fatalf("verification state: %+v %v",out,err)
	}
	refuse:=func(name string,jb,js,ab,as []byte,tr ADCaptureTrust,at time.Time){
		t.Helper()
		if _,err:=VerifyADCaptureArtifacts(jb,js,ab,as,tr,at);err==nil{t.Fatalf("accepted %s",name)}
	}
	refuse("expired approval",jb,js,ab,as,trust,now.Add(5*time.Minute))
	refuse("modified exact job",append([]byte(" "),jb...),js,ab,as,trust,now)
	refuse("wrong purpose",jb,sign(jb,policyPurpose,job.IssuedAt,jpub,jpriv),ab,as,trust,now)
	refuse("duplicate field",append([]byte(`{"schema":"duplicate",`),jb[1:]...),js,ab,as,trust,now)
	changed:=job
	changed.DestinationDrive="G:"
	cb:=marshal(changed)
	refuse("re-signed altered job with old approval",cb,sign(cb,adCaptureJobPurpose,changed.IssuedAt,jpub,jpriv),ab,as,trust,now)
	changed=job
	changed.Operation="windows_bmr_system_state_copy"
	cb=marshal(changed)
	refuse("full-system operation",cb,sign(cb,adCaptureJobPurpose,changed.IssuedAt,jpub,jpriv),ab,as,trust,now)
	changed=job
	changed.WorkerSID="S-1-5-21-9-2-3-1001"
	cb=marshal(changed)
	refuse("other-domain worker",cb,sign(cb,adCaptureJobPurpose,changed.IssuedAt,jpub,jpriv),ab,as,trust,now)
	denied:=approval
	denied.Result="denied"
	db:=marshal(denied)
	refuse("signed denial",jb,js,db,sign(db,adCaptureApprovalPurpose,denied.IssuedAt,apub,apriv),trust,now)
	same:=ADCaptureTrust{JobKey:jpub,JobPin:digest(jpub),ApprovalKey:jpub,ApprovalPin:digest(jpub)}
	refuse("shared authority",jb,js,ab,sign(ab,adCaptureApprovalPurpose,approval.IssuedAt,jpub,jpriv),same,now)
	badPin:=trust
	badPin.ApprovalPin=digest([]byte("other"))
	refuse("wrong pin",jb,js,ab,as,badPin,now)
}
