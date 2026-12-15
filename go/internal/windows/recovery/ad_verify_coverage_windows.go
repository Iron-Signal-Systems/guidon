// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "bytes"
 "encoding/json"
 "fmt"
)

// ADCandidateCoverageReview reports only authenticated inventory accounting.
// It never prints source paths, writer XML, registry data or file contents.
type ADCandidateCoverageReview struct {
 State string
 FilesystemObjects int
 Files int
 Directories int
 ReparseObjects int
 WriterDocuments int
 DeclarationCounts []uint32
 DNSState string
 DirectoryDNSZonesObserved int
 NTDSDatabaseState string
 RegistryHiveState string
 SYSVOLState string
 Review []string
}

// Only three fixed logical entries are retained, never filesystem data.
// Bound total memory as well as each entry; release buffers on every exit.
type adCoverageMetadata struct {
 values map[string][]byte
 total uint64
}
func (c *adCoverageMetadata) consume(e adManifestEntry,p []byte)error{
 switch e.Kind {
 case "snapshot_inventory","directory_services","capture_coverage":
 default:return nil
 }
 if e.Source!=e.Kind||e.Length>adManifestMaxBytes||uint64(len(p))>adManifestMaxBytes-c.total{
  return fmt.Errorf("coverage metadata exceeds bounds")
 }
 if c.values==nil{c.values=map[string][]byte{}}
 if uint64(len(c.values[e.Kind]))+uint64(len(p))>e.Length{return fmt.Errorf("coverage metadata range mismatch")}
 c.values[e.Kind]=append(c.values[e.Kind],p...)
 c.total+=uint64(len(p))
 return nil
}
func (c *adCoverageMetadata) clear(){
 for _,b:=range c.values{clear(b)}
 c.values=nil;c.total=0
}
func (c *adCoverageMetadata) review(m adRecoveryManifest)(out ADCandidateCoverageReview,err error){
 var inventory ADSnapshotInventory
 var services ADDirectoryServicesObservation
 var recorded adCaptureCoverageReport
 for _,x:=range []struct{kind string;dst any}{
  {"snapshot_inventory",&inventory},{"directory_services",&services},{"capture_coverage",&recorded},
 }{
  b:=c.values[x.kind]
  if len(b)==0||json.Unmarshal(b,x.dst)!=nil{return out,fmt.Errorf("missing or invalid authenticated %s",x.kind)}
 }
 plan,err:=buildADSnapshotCapturePlan(inventory)
 if err!=nil{return out,fmt.Errorf("authenticated snapshot plan rejected: %w",err)}
 scope:=inventory.Preview.Boundary.Candidate
 computed,err:=assessADCapturedComponents(scope,plan,m.Entries)
 if err!=nil{return out,err}
 actual,err:=json.Marshal(computed)
 if err!=nil{return out,err}
 expected,err:=json.Marshal(recorded)
 if err!=nil||!bytes.Equal(actual,expected){return out,fmt.Errorf("authenticated coverage report differs from recomputed accounting")}
 if !sameADObservationHost(scope.Host,services.Host)||len(services.Blockers)!=0||
 services.State!="service_requirements_observed_coverage_unverified"{
  return out,fmt.Errorf("authenticated service observation mismatch")
 }
 // Verify the manifest includes exactly the selected writer documents
 // and one candidate requester document. Presence is not XML validation.
 writers:=map[string]bool{}
 for _,w:=range scope.SelectedWriters{
  name:="writer/"+w.InstanceID
  if writers[name]{return out,fmt.Errorf("duplicate selected writer")}
  writers[name]=true
 }
 requester:=0
 for _,e:=range m.Entries{
  switch e.Kind{
  case "file":out.Files++
  case "directory":out.Directories++
  case "reparse":out.ReparseObjects++
  case "writer_xml":
   if !writers[e.Source]||e.Length%2!=0{return out,fmt.Errorf("unexpected writer document")}
   delete(writers,e.Source);out.WriterDocuments++
  case "candidate_requester_xml":
   if e.Length%2!=0{return out,fmt.Errorf("invalid requester document length")}
   requester++
  case "requester_xml":return out,fmt.Errorf("unexpected completed requester document")
  }
 }
 if len(writers)!=0||requester!=1{return out,fmt.Errorf("required candidate writer documents absent")}
 out.State="authenticated_inventory_accounted_restore_coverage_unverified"
 out.FilesystemObjects=computed.FilesystemObjects
 out.DeclarationCounts=computed.DeclarationCounts
 out.DNSState=services.DNSState
 out.DirectoryDNSZonesObserved=scope.DirectoryDNSZoneCount
 out.NTDSDatabaseState=computed.NTDSDatabaseState
 out.RegistryHiveState=computed.RegistryHiveState
 out.SYSVOLState=computed.SYSVOLState
 // Only fixed messages produced by the existing assessor are returned.
 out.Review=computed.Review
 return out,nil
}
