// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxPolicyBytes = 8192
	policyPurpose = "GUIDON:LOCAL-CAPTURE-POLICY:V1"
)

// CapturePolicy is a proposed standalone capture authorization input.
// Verification alone must not authorize execution.
type CapturePolicy struct {
	Schema string `json:"schema"`
	SchemaVersion int `json:"schema_version"`
	OperationID string `json:"operation_id"`
	Host string `json:"host"`
	DomainGUID string `json:"domain_guid"`
	WorkerSID string `json:"worker_sid"`
	DestinationDrive string `json:"destination_drive"`
	DestinationVolumeGUID string `json:"destination_volume_guid"`
	MinimumAvailableBytes uint64 `json:"minimum_available_bytes"`
	IssuedAt string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
	Operation string `json:"operation"`
	PlanSHA256 string `json:"plan_sha256"`
}

type policySignature struct {
	Schema string `json:"schema"`
	SchemaVersion int `json:"schema_version"`
	SignatureID string `json:"signature_id"`
	Purpose string `json:"purpose"`
	Algorithm string `json:"algorithm"`
	SigningKeyID string `json:"signing_key_id"`
	PayloadSHA256 string `json:"payload_sha256"`
	CreatedAt string `json:"created_at"`
	Signature string `json:"signature"`
}

func digest(b []byte) string {
	v := sha256.Sum256(b)
	return "sha256:"+hex.EncodeToString(v[:])
}

// flatJSON rejects duplicate, unknown and noncanonical member names,
// nested values and missing fields before decoding the exact payload.
func flatJSON(b []byte, dst any, fields ...string) error {
	if len(b)==0 || len(b)>maxPolicyBytes || !utf8.Valid(b) || bytes.HasPrefix(b,[]byte{0xef,0xbb,0xbf}) {
		return fmt.Errorf("invalid artifact encoding or length")
	}
	d:=json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	start,err:=d.Token()
	if err!=nil || start!=json.Delim('{') {return fmt.Errorf("expected flat JSON object")}
	allowed:=map[string]bool{}
	for _,f:=range fields {allowed[f]=true}
	seen:=map[string]bool{}
	for d.More() {
		k,err:=d.Token()
		if err!=nil {return err}
		key,ok:=k.(string)
		if !ok || !allowed[key] || seen[key] {return fmt.Errorf("unknown or duplicate field %v",k)}
		seen[key]=true
		v,err:=d.Token()
		if err!=nil {return err}
		switch x:=v.(type) {
		case string:
			if len(x)==0 || len(x)>512 {return fmt.Errorf("invalid string length for %s",key)}
			for _,r:=range x {if r<0x20 || r>0x7e {return fmt.Errorf("non-ASCII value for %s",key)}}
		case json.Number:
			if len(x)>20 {return fmt.Errorf("invalid number length")}
		default:
			return fmt.Errorf("invalid scalar value for %s",key)
		}
	}
	if end,err:=d.Token();err!=nil || end!=json.Delim('}') {return fmt.Errorf("invalid object ending")}
	if _,err:=d.Token();err!=io.EOF {return fmt.Errorf("trailing JSON data")}
	if len(seen)!=len(allowed) {return fmt.Errorf("missing required fields")}
	d=json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}

func lowerHex(s string,n int) bool {
	if len(s)!=n || strings.ToLower(s)!=s {return false}
	_,err:=hex.DecodeString(s)
	return err==nil
}

func uuid(s string,v7 bool) bool {
	if len(s)!=36 || s[8]!='-' || s[13]!='-' || s[18]!='-' || s[23]!='-' {return false}
	if !lowerHex(strings.ReplaceAll(s,"-",""),32) {return false}
	return !v7 || (s[14]=='7' && strings.ContainsRune("89ab",rune(s[19])))
}

func utc(s string) (time.Time,error) {
	if !strings.HasSuffix(s,"Z") {return time.Time{},fmt.Errorf("UTC Z required")}
	t,err:=time.Parse(time.RFC3339Nano,s)
	if err!=nil {return t,err}
	if t.Format(time.RFC3339Nano)!=s {return t,fmt.Errorf("noncanonical timestamp")}
	return t,nil
}

func (p CapturePolicy) validate(now time.Time) error {
	if p.Schema!="guidon.local_capture_policy" || p.SchemaVersion!=1 || p.Operation!="windows_bmr_system_state_copy" {
		return fmt.Errorf("unsupported capture policy")
	}
	if !uuid(p.OperationID,true) || !uuid(p.DomainGUID,false) {return fmt.Errorf("invalid policy identifier")}
	if p.Host=="" || p.WorkerSID=="" {return fmt.Errorf("missing host or worker binding")}
	root,err:=driveRoot(p.DestinationDrive)
	if err!=nil || root[:2]!=p.DestinationDrive {return fmt.Errorf("invalid canonical destination drive")}
	g:=p.DestinationVolumeGUID
	if len(g)!=49 || !strings.HasPrefix(g,`\\?\Volume{`) || !strings.HasSuffix(g,`}\`) || !uuid(g[11:47],false) {
		return fmt.Errorf("invalid destination volume GUID")
	}
	if !validDigest(p.PlanSHA256) {return fmt.Errorf("invalid capture plan digest")}
	if p.MinimumAvailableBytes==0 {return fmt.Errorf("minimum capacity required")}
	start,err:=utc(p.IssuedAt)
	if err!=nil {return err}
	end,err:=utc(p.ExpiresAt)
	if err!=nil {return err}
	if !end.After(start) || end.Sub(start)>24*time.Hour || now.Before(start) || !now.Before(end) {
		return fmt.Errorf("policy outside permitted lifetime")
	}
	return nil
}

func (s policySignature) statement() []byte {
	return []byte("GUIDON-SIGNATURE-V1\n"+
		"signature_id="+s.SignatureID+"\n"+
		"purpose="+s.Purpose+"\n"+
		"algorithm="+s.Algorithm+"\n"+
		"signing_key_id="+s.SigningKeyID+"\n"+
		"payload_sha256="+s.PayloadSHA256+"\n"+
		"created_at="+s.CreatedAt+"\n")
}

// VerifyProposedCapturePolicy verifies exact bytes using a supplied trust
// anchor. The caller still has to establish trusted key custody and local
// authorization, replay exclusion and critical-volume coverage.
func VerifyProposedCapturePolicy(payload,signature []byte,key ed25519.PublicKey,now time.Time) (CapturePolicy,error) {
	var p CapturePolicy
	var s policySignature
	if err:=flatJSON(payload,&p,"schema","schema_version","operation_id","host","domain_guid","worker_sid","destination_drive","destination_volume_guid","minimum_available_bytes","issued_at","expires_at","operation","plan_sha256");err!=nil {return p,err}
	if err:=p.validate(now);err!=nil {return p,err}
	if err:=flatJSON(signature,&s,"schema","schema_version","signature_id","purpose","algorithm","signing_key_id","payload_sha256","created_at","signature");err!=nil {return p,err}
	if s.Schema!="guidon.signature" || s.SchemaVersion!=1 || s.Purpose!=policyPurpose || s.Algorithm!="ed25519" || !uuid(s.SignatureID,true) {
		return p,fmt.Errorf("unsupported signature envelope")
	}
	if len(key)!=ed25519.PublicKeySize || s.SigningKeyID!=digest(key) || s.PayloadSHA256!=digest(payload) || !lowerHex(s.Signature,128) {
		return p,fmt.Errorf("signature key, payload or encoding mismatch")
	}
	created,err:=utc(s.CreatedAt)
	if err!=nil {return p,err}
	issued,_:=utc(p.IssuedAt)
	if created.Before(issued) || created.After(now) {return p,fmt.Errorf("signature outside policy lifetime")}
	raw,err:=hex.DecodeString(s.Signature)
	if err!=nil || !ed25519.Verify(key,s.statement(),raw) {return p,fmt.Errorf("policy signature invalid")}
	return p,nil
}

// matchPreflight verifies policy binding without claiming authorization.
func matchPreflight(p CapturePolicy,host,sid string,f PreflightBinding) error {
	if !strings.EqualFold(host,p.Host) || sid!=p.WorkerSID || !strings.EqualFold(f.DomainGUID,p.DomainGUID) ||
		!strings.EqualFold(f.VolumeGUID,p.DestinationVolumeGUID) || f.Drive!=p.DestinationDrive || f.Minimum!=p.MinimumAvailableBytes || f.PlanSHA256!=p.PlanSHA256 {
		return fmt.Errorf("capture policy does not match local observations")
	}
	return nil
}

type PreflightBinding struct {
	DomainGUID,VolumeGUID,Drive string
	PlanSHA256 string
	Minimum uint64
}
