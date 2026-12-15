// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon Source Review License,
// Version 1.0, found in the repository root LICENSE file.

package recovery

import (
 "encoding/json"
 "fmt"
 "io"
 "sort"
 "time"

 "github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// This report distinguishes a valid captured requester document from a
// completed system-state backup. The current candidate never sent
// BackupComplete. The observed expiration encoding is interpreted only
// as a diagnostic; even a future inferred expiration proves neither
// valid source time nor recovery eligibility.
type ADRequesterReview struct {
 State string
 DocumentSHA256 string
 Components []ad.SavedVSSComponent
 ExplicitComponentsExpected int
 SelectionMatches bool
 NTDSExpirationState string
 NTDSExpirationFormatState string `json:",omitempty"`
 NTDSInferredExpirationUTC string `json:",omitempty"`
 NTDSExpirationReviewUTC string `json:",omitempty"`
 NTDSWriterlessRestoreFlag string `json:",omitempty"`
 SystemWriterSelected bool
 SystemStateCoverage string
 BackupCompletionState string
}

type adSavedComponentKey struct {
 Writer,Instance,Path,Name string
 Type uint32
}

func assessADSavedRequester(selection ad.ADSelection,rows []ad.SavedVSSComponent,now time.Time)(out ADRequesterReview,err error){
 out.State="saved_requester_selection_review_required"
 out.SystemStateCoverage="not_established"
 out.BackupCompletionState="candidate_backup_complete_not_dispatched"
 out.NTDSExpirationState="ntds_metadata_not_observed"
 expected:=map[adSavedComponentKey]bool{}
 for _,w:=range selection.Writers{
  if w.WriterID=="e8132975-6f93-4464-a53e-1050253ae220"{out.SystemWriterSelected=true}
  for _,c:=range w.Components{
   if c.Inclusion=="implicit_under_selectable_ancestor"{continue}
   if c.Inclusion!="explicit_candidate"||c.Ref.WriterID!=w.WriterID||c.Ref.InstanceID!=w.InstanceID{return out,fmt.Errorf("invalid reviewed component selection")}
   k:=adSavedComponentKey{w.WriterID,w.InstanceID,c.Ref.LogicalPath,c.Ref.Name,c.Type}
   if expected[k]{return out,fmt.Errorf("duplicate expected requester component")}
   expected[k]=true
  }
 }
 out.ExplicitComponentsExpected=len(expected)
 if len(expected)==0{return out,fmt.Errorf("empty expected requester selection")}
 out.SelectionMatches=len(rows)==len(expected)
 seen:=map[adSavedComponentKey]bool{}
 ntds:=0
 var ntdsComponent ad.SavedVSSComponent
 for _,c:=range rows{
  k:=adSavedComponentKey{c.WriterID,c.InstanceID,c.LogicalPath,c.Name,c.Type}
  if seen[k]||!expected[k]{out.SelectionMatches=false}
  seen[k]=true
  if c.WriterID=="b2014c9e-8711-4c5c-a5a9-3cf384484757"{
   ntds++
   ntdsComponent=c
  }
 }
 out.Components=append([]ad.SavedVSSComponent(nil),rows...)
 switch{
 case !out.SelectionMatches:
  out.NTDSExpirationState="requester_selection_mismatch"
 case ntds!=1:
  out.NTDSExpirationState="ntds_component_count_requires_review"
 case ntdsComponent.Name!="ntds"||ntdsComponent.Type!=1:
  out.NTDSExpirationState="ntds_component_identity_requires_review"
 default:
  assessNTDSExpiration(&out,ntdsComponent,now)
 }
 if out.SelectionMatches{out.State="saved_requester_selection_accounted_recovery_unverified"}
 // Never disclose a sample from an unmatched, ambiguous, or unexpected
 // component. The native interpretation itself is excluded from row JSON.
 for i:=range out.Components{
  c:=&out.Components[i]
  if !out.SelectionMatches||ntds!=1||c.WriterID!="b2014c9e-8711-4c5c-a5a9-3cf384484757"||c.Name!="ntds"||c.Type!=1{
   c.NTDSMetadataSample=""
   c.NTDSInterpretation=ad.NTDSMetadataInterpretation{}
  }
 }
 sort.Slice(out.Components,func(i,j int)bool{
  a,b:=out.Components[i],out.Components[j]
  if a.WriterID!=b.WriterID{return a.WriterID<b.WriterID}
  if a.InstanceID!=b.InstanceID{return a.InstanceID<b.InstanceID}
  if a.LogicalPath!=b.LogicalPath{return a.LogicalPath<b.LogicalPath}
  return a.Name<b.Name
 })
 return out,nil
}

// assessNTDSExpiration reports evidence, not authorization. Treat equality
// as inferred expiry; the supplied review clock is not attested source
// time. No expiry comparison can establish that a backup is recoverable.
func assessNTDSExpiration(out *ADRequesterReview,c ad.SavedVSSComponent,now time.Time){
 switch c.BackupMetadataState{
 case "absent":
  out.NTDSExpirationState="expiration_metadata_absent"
 case "present_opaque_format_unverified":
  out.NTDSExpirationState="present_expiration_format_unverified"
  i:=c.NTDSInterpretation
  switch i.FormatState{
  case "unrecognized_or_malformed":
   out.NTDSExpirationFormatState=i.FormatState
   out.NTDSExpirationState="expiration_format_unrecognized_or_malformed"
  case "observed_format_interpretation_unverified":
   if i.ExpirationUTC.IsZero()||(i.WriterlessRestore!="Y"&&i.WriterlessRestore!="N"){return}
   out.NTDSExpirationFormatState=i.FormatState
   out.NTDSInferredExpirationUTC=i.ExpirationUTC.UTC().Format(time.RFC3339)
   out.NTDSWriterlessRestoreFlag=i.WriterlessRestore
   if now.IsZero(){
    out.NTDSExpirationState="inferred_expiration_review_time_unavailable"
    return
   }
   out.NTDSExpirationReviewUTC=now.UTC().Format(time.RFC3339Nano)
   if !now.Before(i.ExpirationUTC){
    out.NTDSExpirationState="inferred_expired_semantics_unverified"
   }else{
    out.NTDSExpirationState="inferred_future_expiration_semantics_unverified"
   }
  }
 default:
  out.NTDSExpirationState="expiration_getter_unavailable"
 }
}

func reviewADSavedRequester(m adRecoveryManifest,metadata *adCoverageMetadata,open adStageStreamOpener,examine func([]byte)([]ad.SavedVSSComponent,error),now time.Time)(out ADRequesterReview,err error){
 if open==nil||examine==nil{return out,fmt.Errorf("saved requester review requires authenticated range")}
 var inventory ADSnapshotInventory
 if err:=json.Unmarshal(metadata.values["snapshot_inventory"],&inventory);err!=nil{return out,err}
 var entry *adManifestEntry
 for _,e:=range m.Entries{
  if e.Kind!="candidate_requester_xml"{continue}
  if entry!=nil{return out,fmt.Errorf("duplicate saved requester")}
  copy:=e;entry=&copy
 }
 if entry==nil||entry.Length==0||entry.Length>16<<20||entry.Length%2!=0{return out,fmt.Errorf("invalid saved requester identity")}
 src,err:=open(*entry)
 if err!=nil{return out,err}
 if src==nil{return out,fmt.Errorf("missing saved requester stream")}
 raw,readErr:=io.ReadAll(io.LimitReader(src,int64(entry.Length)+1))
 defer clear(raw)
 closeErr:=src.Close()
 if readErr!=nil||closeErr!=nil||uint64(len(raw))!=entry.Length||digest(raw)!=entry.SHA256{return out,fmt.Errorf("saved requester range verification failed")}
 rows,err:=examine(raw)
 if err!=nil{return out,err}
 out,err=assessADSavedRequester(inventory.Preview.Boundary.Candidate.Selection,rows,now)
 if err!=nil{return out,err}
 out.DocumentSHA256=entry.SHA256
 return out,nil
}
