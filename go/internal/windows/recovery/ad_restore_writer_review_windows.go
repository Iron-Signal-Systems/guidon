// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "encoding/json"
 "fmt"
 "io"
 "reflect"
 "sort"

 "github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADWriterRestoreReview reports saved metadata, not a supported restore
// or completed backup. No private writer metadata, paths or XML are emitted.
type ADWriterRestoreReview struct {
 State string
 Writers []ADWriterRestoreContract
 CandidateRequesterPresent bool
 CandidateRequesterSHA256 string
 CandidateRequesterState string
 SystemStateCoverage string
}

type ADWriterRestoreContract struct {
 Name,WriterID string
 Usage,Source,BackupSchema uint32
 RestoreMethod,WriterRestore uint32
 RestoreService string
 UserProcedurePresent,RebootRequired bool
 Components,PrivateRestoreMetadata,NotifyOnBackupComplete,SelectableForRestore int
 AlternateMappings int
 InventoryMatches bool
 DocumentSHA256 string
}

// Compare the exact native identity and base restore/component contract
// with the independent authenticated same-session inventory. Extended
// snapshot exclusions are intentionally not queried on a saved document.
func sameADSavedWriterContract(a,b ad.VSSWriterObservation)bool{
 if a.Details==nil||b.Details==nil{return false}
 x,y:=a.Details,b.Details
 return a.WriterID==b.WriterID&&a.InstanceID==b.InstanceID&&a.Name==b.Name&&
 a.Usage==b.Usage&&a.Source==b.Source&&a.BackupSchema==b.BackupSchema&&
 a.IncludeFileCount==b.IncludeFileCount&&a.ExcludeFileCount==b.ExcludeFileCount&&a.ComponentCount==b.ComponentCount&&
 x.RestoreMethod==y.RestoreMethod&&x.WriterRestore==y.WriterRestore&&x.RestoreService==y.RestoreService&&
 x.UserProcedurePresent==y.UserProcedurePresent&&x.RebootRequired==y.RebootRequired&&
 reflect.DeepEqual(x.Components,y.Components)&&reflect.DeepEqual(x.AlternateMappings,y.AlternateMappings)
}

// The exact range opener must be backed by a fully authenticated package.
// Read each bounded XML document in memory and free the buffer after use.
// The candidate requester document is accounted for but deliberately not
// initialized as a restore requester in this read-only review.
func reviewADSavedWriterContracts(m adRecoveryManifest,metadata *adCoverageMetadata,open adStageStreamOpener,examine func([]byte)(ad.VSSWriterObservation,error))(out ADWriterRestoreReview,err error){
 if open==nil||examine==nil{return out,fmt.Errorf("saved writer review requires authenticated range reader")}
 var inventory ADSnapshotInventory
 if err:=json.Unmarshal(metadata.values["snapshot_inventory"],&inventory);err!=nil{return out,fmt.Errorf("missing authenticated writer inventory")}
 expected:=map[string]ad.VSSWriterObservation{}
 for _,w:=range inventory.Preview.Boundary.Candidate.SelectedWriters{
  source:="writer/"+w.InstanceID
  if _,ok:=expected[source];ok||w.Details==nil{return out,fmt.Errorf("invalid selected writer inventory")}
  expected[source]=w
 }
 if len(expected)==0{return out,fmt.Errorf("no selected writers")}
 out.State="saved_writer_contracts_reviewed_restore_unverified"
 out.SystemStateCoverage="not_established"
 out.CandidateRequesterState="not_present"
 for _,e:=range m.Entries{
  if e.Kind=="candidate_requester_xml"{
   if out.CandidateRequesterPresent{return out,fmt.Errorf("duplicate candidate requester")}
   out.CandidateRequesterPresent=true;out.CandidateRequesterSHA256=e.SHA256
   out.CandidateRequesterState="authenticated_candidate_document_not_initialized_for_restore"
   continue
  }
  if e.Kind!="writer_xml"{continue}
  w,ok:=expected[e.Source]
  if !ok||e.Length==0||e.Length>16<<20||e.Length%2!=0{return out,fmt.Errorf("unexpected saved writer document")}
  src,err:=open(e)
  if err!=nil{return out,err}
  raw,readErr:=io.ReadAll(io.LimitReader(src,int64(e.Length)+1))
  closeErr:=src.Close()
  if readErr!=nil||closeErr!=nil||uint64(len(raw))!=e.Length||digest(raw)!=e.SHA256{
   clear(raw);return out,fmt.Errorf("saved writer document range verification failed")
  }
  got,err:=examine(raw)
  clear(raw)
  if err!=nil{return out,fmt.Errorf("native examination of %s: %w",w.Name,err)}
  if got.WriterID!=w.WriterID||got.InstanceID!=w.InstanceID||got.Details==nil{return out,fmt.Errorf("saved writer identity mismatch")}
  d:=got.Details
  row:=ADWriterRestoreContract{Name:w.Name,WriterID:w.WriterID,Usage:got.Usage,Source:got.Source,BackupSchema:got.BackupSchema,
   RestoreMethod:d.RestoreMethod,WriterRestore:d.WriterRestore,RestoreService:d.RestoreService,
   UserProcedurePresent:d.UserProcedurePresent,RebootRequired:d.RebootRequired,Components:len(d.Components),
   AlternateMappings:len(d.AlternateMappings),InventoryMatches:sameADSavedWriterContract(w,got),DocumentSHA256:e.SHA256}
  for _,c:=range d.Components{
   if c.PrivateRestoreMetadata{row.PrivateRestoreMetadata++}
   if c.NotifyOnBackupComplete{row.NotifyOnBackupComplete++}
   if c.SelectableForRestore{row.SelectableForRestore++}
  }
  if !row.InventoryMatches{out.State="saved_writer_contract_difference_requires_review"}
  out.Writers=append(out.Writers,row)
  delete(expected,e.Source)
 }
 if len(expected)!=0||!out.CandidateRequesterPresent{return out,fmt.Errorf("required saved recovery documents absent")}
 sort.Slice(out.Writers,func(i,j int)bool{return out.Writers[i].WriterID<out.Writers[j].WriterID})
 return out,nil
}
