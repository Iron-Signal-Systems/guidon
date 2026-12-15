// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "bytes"
 "encoding/json"
 "io"
 "testing"

 "github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// The comparison policy is tested independently of the Windows API.
// Actual native decoding is exercised against the authenticated DC16
// documents on the verification host, not fabricated proprietary XML.
func TestADSavedWriterContractReview(t *testing.T){
 writer:=ad.VSSWriterObservation{
  Name:"Synthetic writer",WriterID:"11111111-1111-4111-8111-111111111111",
  InstanceID:"22222222-2222-4222-8222-222222222222",Usage:1,ComponentCount:1,
  Details:&ad.VSSWriterDetails{RestoreMethod:2,WriterRestore:3,
   Components:[]ad.VSSComponentObservation{{Name:"Fixture",PrivateRestoreMetadata:true,SelectableForRestore:true,NotifyOnBackupComplete:true}}},
 }
 inventory:=ADSnapshotInventory{Preview:ADFilePreview{Boundary:ADRecoveryBoundaryObservation{Candidate:ADRecoveryScopeCandidate{SelectedWriters:[]ad.VSSWriterObservation{writer}}}}}
 b,err:=json.Marshal(inventory)
 if err!=nil{t.Fatal(err)}
 metadata:=adCoverageMetadata{values:map[string][]byte{"snapshot_inventory":b}}
 raw:=[]byte{'x',0}
 m:=adRecoveryManifest{Entries:[]adManifestEntry{
  {Kind:"writer_xml",Source:"writer/"+writer.InstanceID,Length:uint64(len(raw)),SHA256:digest(raw)},
  {Kind:"candidate_requester_xml",Source:"candidate_requester_xml",Length:2,SHA256:digest(raw)},
 }}
 open:=func(e adManifestEntry)(io.ReadCloser,error){return io.NopCloser(bytes.NewReader(raw)),nil}
 native:=func([]byte)(ad.VSSWriterObservation,error){return writer,nil}
 out,err:=reviewADSavedWriterContracts(m,&metadata,open,native)
 if err!=nil||len(out.Writers)!=1||!out.Writers[0].InventoryMatches||out.Writers[0].PrivateRestoreMetadata!=1||
 out.Writers[0].SelectableForRestore!=1||out.Writers[0].NotifyOnBackupComplete!=1||
 !out.CandidateRequesterPresent||out.SystemStateCoverage!="not_established"{t.Fatalf("saved review %+v %v",out,err)}
 changed:=writer
 changedDetails:=*writer.Details;changedDetails.RestoreMethod++
 changed.Details=&changedDetails
 out,err=reviewADSavedWriterContracts(m,&metadata,open,func([]byte)(ad.VSSWriterObservation,error){return changed,nil})
 if err!=nil||out.Writers[0].InventoryMatches||out.State!="saved_writer_contract_difference_requires_review"{t.Fatalf("contract discrepancy not reported: %+v %v",out,err)}
 changed.WriterID=writer.InstanceID
 if _,err:=reviewADSavedWriterContracts(m,&metadata,open,func([]byte)(ad.VSSWriterObservation,error){return changed,nil});err==nil{t.Fatal("foreign writer accepted")}
 missing:=m;missing.Entries=m.Entries[:1]
 if _,err:=reviewADSavedWriterContracts(missing,&metadata,open,native);err==nil{t.Fatal("missing requester accepted")}
 bad:=func(adManifestEntry)(io.ReadCloser,error){return io.NopCloser(bytes.NewReader([]byte{'y',0})),nil}
 if _,err:=reviewADSavedWriterContracts(m,&metadata,bad,native);err==nil{t.Fatal("wrong document bytes accepted")}
}
