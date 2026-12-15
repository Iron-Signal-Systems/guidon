// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon Source Review License,
// Version 1.0, found in the repository root LICENSE file.

package recovery

import (
 "testing"

 "github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADSavedRequesterSelection(t *testing.T){
 const writer="b2014c9e-8711-4c5c-a5a9-3cf384484757"
 const instance="11111111-1111-4111-8111-111111111111"
 ref:=ad.VSSComponentRef{WriterID:writer,InstanceID:instance,Name:"NTDS"}
 selection:=ad.ADSelection{Writers:[]ad.ADWriterCandidate{
  {WriterID:writer,InstanceID:instance,Components:[]ad.ADComponentCandidate{
   {Ref:ref,Type:1,Inclusion:"explicit_candidate"},
  }},
 }}
 rows:=[]ad.SavedVSSComponent{{WriterID:writer,InstanceID:instance,Name:ref.Name,Type:1,BackupMetadataState:"present_opaque_format_unverified"}}
 got,err:=assessADSavedRequester(selection,rows)
 if err!=nil||!got.SelectionMatches||got.ExplicitComponentsExpected!=1||got.SystemWriterSelected||
 got.NTDSExpirationState!="present_expiration_format_unverified"||got.SystemStateCoverage!="not_established"||
 got.BackupCompletionState!="candidate_backup_complete_not_dispatched"{
  t.Fatalf("requester report: %+v %v",got,err)
 }
 got,err=assessADSavedRequester(selection,append(rows,rows[0]))
 if err!=nil||got.SelectionMatches{t.Fatal("duplicate component accepted")}
 got,err=assessADSavedRequester(selection,nil)
 if err!=nil||got.SelectionMatches{t.Fatal("missing component accepted")}
 rows[0].BackupMetadataState="absent"
 got,err=assessADSavedRequester(selection,rows)
 if err!=nil||got.NTDSExpirationState!="expiration_metadata_absent"{t.Fatal("absent metadata misreported")}
 rows[0].BackupMetadataState="native_getter_not_available"
 got,err=assessADSavedRequester(selection,rows)
 if err!=nil||got.NTDSExpirationState!="expiration_getter_unavailable"{t.Fatal("native refusal misreported")}
 rows[0].InstanceID="22222222-2222-4222-8222-222222222222"
 got,err=assessADSavedRequester(selection,rows)
 if err!=nil||got.SelectionMatches{t.Fatal("foreign component instance accepted")}
}
