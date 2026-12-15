// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon Source Review License,
// Version 1.0, found in the repository root LICENSE file.

package recovery

import (
 "encoding/json"
 "strings"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADSavedRequesterSelection(t *testing.T){
 const writer="b2014c9e-8711-4c5c-a5a9-3cf384484757"
 const instance="11111111-1111-4111-8111-111111111111"
 ref:=ad.VSSComponentRef{WriterID:writer,InstanceID:instance,Name:"ntds"}
 selection:=ad.ADSelection{Writers:[]ad.ADWriterCandidate{
  {WriterID:writer,InstanceID:instance,Components:[]ad.ADComponentCandidate{
   {Ref:ref,Type:1,Inclusion:"explicit_candidate"},
  }},
 }}
 rows:=[]ad.SavedVSSComponent{{WriterID:writer,InstanceID:instance,Name:ref.Name,Type:1,BackupMetadataState:"present_opaque_format_unverified"}}
 got,err:=assessADSavedRequester(selection,rows,time.Time{})
 if err!=nil||!got.SelectionMatches||got.ExplicitComponentsExpected!=1||got.SystemWriterSelected||
 got.NTDSExpirationState!="present_expiration_format_unverified"||got.SystemStateCoverage!="not_established"||
 got.BackupCompletionState!="candidate_backup_complete_not_dispatched"{
  t.Fatalf("requester report: %+v %v",got,err)
 }
 got,err=assessADSavedRequester(selection,append(rows,rows[0]),time.Time{})
 if err!=nil||got.SelectionMatches{t.Fatal("duplicate component accepted")}
 got,err=assessADSavedRequester(selection,nil,time.Time{})
 if err!=nil||got.SelectionMatches{t.Fatal("missing component accepted")}
 rows[0].BackupMetadataState="absent"
 got,err=assessADSavedRequester(selection,rows,time.Time{})
 if err!=nil||got.NTDSExpirationState!="expiration_metadata_absent"{t.Fatal("absent metadata misreported")}
 rows[0].BackupMetadataState="native_getter_not_available"
 got,err=assessADSavedRequester(selection,rows,time.Time{})
 if err!=nil||got.NTDSExpirationState!="expiration_getter_unavailable"{t.Fatal("native refusal misreported")}
 rows[0].InstanceID="22222222-2222-4222-8222-222222222222"
 got,err=assessADSavedRequester(selection,rows,time.Time{})
 if err!=nil||got.SelectionMatches{t.Fatal("foreign component instance accepted")}
}

func TestADNTDSExpirationReview(t *testing.T) {
	const writer = "b2014c9e-8711-4c5c-a5a9-3cf384484757"
	const instance = "11111111-1111-4111-8111-111111111111"
	const expiry = "2027-06-12T23:02:37Z"
	at := time.Date(2027, time.June, 12, 23, 2, 37, 0, time.UTC)
	ref := ad.VSSComponentRef{WriterID: writer, InstanceID: instance, Name: "ntds"}
	selection := ad.ADSelection{Writers: []ad.ADWriterCandidate{
		{WriterID: writer, InstanceID: instance, Components: []ad.ADComponentCandidate{
			{Ref: ref, Type: 1, Inclusion: "explicit_candidate"},
		}},
	}}
	row := ad.SavedVSSComponent{
		WriterID: writer, InstanceID: instance, Name: ref.Name, Type: 1,
		BackupMetadataState: "present_opaque_format_unverified",
		NTDSInterpretation: ad.NTDSMetadataInterpretation{
			FormatState: "observed_format_interpretation_unverified", ExpirationUTC: at, WriterlessRestore: "Y",
		},
	}
	for _, tc := range []struct{
		name string
		now time.Time
		state string
	}{
		{"future", at.Add(-time.Nanosecond), "inferred_future_expiration_semantics_unverified"},
		{"equal", at, "inferred_expired_semantics_unverified"},
		{"past", at.Add(time.Nanosecond), "inferred_expired_semantics_unverified"},
		{"unavailable_clock", time.Time{}, "inferred_expiration_review_time_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := assessADSavedRequester(selection, []ad.SavedVSSComponent{row}, tc.now)
			if err != nil || !got.SelectionMatches || got.NTDSExpirationState != tc.state ||
				got.NTDSInferredExpirationUTC != expiry || got.NTDSWriterlessRestoreFlag != "Y" ||
				got.NTDSExpirationFormatState != "observed_format_interpretation_unverified" ||
				got.State != "saved_requester_selection_accounted_recovery_unverified" ||
				got.SystemStateCoverage != "not_established" || got.BackupCompletionState != "candidate_backup_complete_not_dispatched" {
				t.Fatalf("expiration review: %+v %v", got, err)
			}
			if tc.now.IsZero() && got.NTDSExpirationReviewUTC != "" {
				t.Fatal("unavailable clock reported as observed")
			}
			raw, err := json.Marshal(got)
			if err != nil || strings.Contains(string(raw), "NTDSMetadataSample") ||
				strings.Contains(string(raw), "NTDSInterpretation") {
				t.Fatal("normal review disclosed private metadata")
			}
		})
	}
	// A writer flag is independent of the time comparison, not permission.
	negative := row
	negative.NTDSInterpretation.WriterlessRestore = "N"
	got, err := assessADSavedRequester(selection, []ad.SavedVSSComponent{negative}, at)
	if err != nil || got.NTDSWriterlessRestoreFlag != "N" || got.NTDSExpirationState != "inferred_expired_semantics_unverified" {
		t.Fatalf("negative flag interpretation: %+v %v", got, err)
	}
	bad := row
	bad.NTDSInterpretation = ad.NTDSMetadataInterpretation{FormatState: "unrecognized_or_malformed"}
	got, err = assessADSavedRequester(selection, []ad.SavedVSSComponent{bad}, at)
	if err != nil || got.NTDSExpirationState != "expiration_format_unrecognized_or_malformed" ||
		got.NTDSInferredExpirationUTC != "" || got.NTDSWriterlessRestoreFlag != "" {
		t.Fatalf("unrecognized format: %+v %v", got, err)
	}
	// Even valid metadata is not reported from a foreign instance,
	// duplicate row, or mismatched component. Raw lab samples are suppressed.
	row.NTDSMetadataSample = "ExpirationTime=13457314957;WriterlessRestore=Y"
	foreign := row
	foreign.InstanceID = "22222222-2222-4222-8222-222222222222"
	wrongType := row
	wrongType.Type = 2
	for _, rows := range [][]ad.SavedVSSComponent{{foreign}, {row, row}, {wrongType}, nil} {
		got, err = assessADSavedRequester(selection, rows, at)
		if err != nil || got.SelectionMatches || got.NTDSExpirationState != "requester_selection_mismatch" ||
			got.NTDSInferredExpirationUTC != "" || got.NTDSWriterlessRestoreFlag != "" {
			t.Fatalf("unmatched interpretation: %+v %v", got, err)
		}
		for _, c := range got.Components {
			if c.NTDSMetadataSample != "" || c.NTDSInterpretation.FormatState != "" {
				t.Fatal("unmatched metadata leaked")
			}
		}
	}
	// A matched but unexpected NTDS component identity is not interpreted.
	selection.Writers[0].Components[0].Ref.Name = "unexpected"
	row.Name = "unexpected"
	got, err = assessADSavedRequester(selection, []ad.SavedVSSComponent{row}, at)
	if err != nil || !got.SelectionMatches || got.NTDSExpirationState != "ntds_component_identity_requires_review" ||
		got.NTDSWriterlessRestoreFlag != "" || got.Components[0].NTDSMetadataSample != "" {
		t.Fatalf("unexpected NTDS identity: %+v %v", got, err)
	}
}
