// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "encoding/json"
 "fmt"
 "io"
 "sort"
 "strings"
)

// ADRestorePreflight is a read-only report. Counts are emitted only
// after complete package authentication. No source paths, file bytes,
// security descriptors or executable destination mappings are returned.
type ADRestorePreflight struct {
 State string
 SourceVolumes int
 CapturedDirectories int
 ScaffoldDirectories int
 PhysicalFiles int
 HardLinkAliases int
 MappedJunctions int
 HeldJunctions int
 JunctionMetadataVerified int
 JunctionMetadataBlocked int
 MetadataBlockedObjects int
 StreamObjects int
 StreamBlockedObjects int
 StreamTypes map[uint32]int
 UnsupportedStreamTypes map[uint32]int
 Blockers []string
}

// Each captured volume gets its own relative namespace. Missing ancestors
// are scaffolds, not captured metadata. A file or reparse object cannot
// be a parent. Reject case collisions including implicit ancestors.
func planADRestoreTree(entries []adManifestEntry)(volumes,dirs,scaffolds int,err error){
 type node struct{ path,kind string }
 nodes:=map[string]node{}
 roots:=map[string]bool{}
 add:=func(path,kind string)error{
  key:=strings.ToUpper(path)
  if old,ok:=nodes[key];ok{
   if old.path!=path||old.kind!="directory"&&old.kind!="scaffold"||
    kind!="directory"&&kind!="scaffold"{return fmt.Errorf("conflicting staging path or non-directory ancestor")}
   if old.kind=="directory"||kind=="scaffold"{return nil}
  }
  nodes[key]=node{path,kind}
  if len(nodes)>4*adManifestMaxEntries{return fmt.Errorf("staging tree node limit exceeded")}
  return nil
 }
 for _,e:=range entries{
  if e.Kind!="file"&&e.Kind!="directory"&&e.Kind!="reparse"{continue}
  if err:=validateADManifestPath(e.Source);err!=nil{return 0,0,0,err}
  if err:=validateADRestoreJunctionRelative(e.Source[49:]);err!=nil{return 0,0,0,err}
  root:=e.Source[:49]
  roots[root]=true
  parts:=strings.Split(e.Source[49:],"\\")
  for i:=1;i<len(parts);i++{
   if err:=add(root+strings.Join(parts[:i],"\\"),"scaffold");err!=nil{return 0,0,0,err}
  }
  if err:=add(e.Source,e.Kind);err!=nil{return 0,0,0,err}
 }
 for _,n:=range nodes{
  switch n.kind{case "directory":dirs++;case "scaffold":scaffolds++}
 }
 // Every volume namespace itself is a scaffold.
 return len(roots),dirs,scaffolds+len(roots),nil
}

// One synchronous observer feeds one pipe at a time into the existing
// backup stream parser. No complete filesystem object is accumulated.
// A parser failure closes the reader, unblocking the producer. The
// caller always closes and joins any outstanding parser on failure.
type adRestoreStreamResult struct{
 evidence adBackupStreamEvidence
 types,unsupported map[uint32]int
 err error
}
type adRestoreStreamReview struct{
 writer *io.PipeWriter
 done chan adRestoreStreamResult
 source string
 remaining uint64
 objects,blocked int
 types,unsupported map[uint32]int
}
func (s *adRestoreStreamReview) abort(){
 if s.writer!=nil{
  _=s.writer.CloseWithError(fmt.Errorf("restore stream review aborted"))
  <-s.done
  s.writer=nil;s.done=nil
 }
}
func (s *adRestoreStreamReview) consume(e adManifestEntry,p []byte)error{
 if e.Kind!="file"&&e.Kind!="directory"&&e.Kind!="reparse"{return nil}
 if s.writer==nil{
  reader,writer:=io.Pipe()
  s.writer=writer;s.done=make(chan adRestoreStreamResult,1)
  s.source=e.Source;s.remaining=e.Length
  done:=s.done
  go func(){
   r:=adRestoreStreamResult{types:map[uint32]int{},unsupported:map[uint32]int{}}
   r.evidence,r.err=inspectADBackupStreamWithPolicy(reader,io.Discard,e.Length,e.Kind,nil,func(id uint32,name []byte)error{
    r.types[id]++
    // Reparse data is accounted, never replayed. The junction planner
    // separately checks the observed relationship and mapped target.
    if e.Kind=="reparse"&&id==adBackupReparse{return nil}
    if err:=adOrdinaryRestoreStreamPolicy(id,name);err!=nil{r.unsupported[id]++}
    return nil
   })
   _=reader.CloseWithError(r.err)
   done<-r
  }()
 }
 if s.source!=e.Source||uint64(len(p))>s.remaining{return fmt.Errorf("restore stream range mismatch")}
 if _,err:=s.writer.Write(p);err!=nil{return fmt.Errorf("native stream preflight failed: %w",err)}
 s.remaining-=uint64(len(p))
 if s.remaining!=0{return nil}
 _=s.writer.Close()
 r:=<-s.done
 s.writer=nil;s.done=nil
 if r.err!=nil{return r.err}
 if r.evidence.Bytes!=e.Length||r.evidence.SHA256!=e.SHA256{return fmt.Errorf("native stream preflight identity mismatch")}
 if s.types==nil{s.types=map[uint32]int{};s.unsupported=map[uint32]int{}}
 for k,v:=range r.types{s.types[k]+=v}
 for k,v:=range r.unsupported{s.unsupported[k]+=v}
 s.objects++
 if len(r.unsupported)!=0{s.blocked++}
 return nil
}

// This is a structural preflight, not execution authorization. Known
// unsupported cases are reported instead of turning valid encrypted
// package bytes into an integrity failure. A future staging coordinator
// must use the same planners and independently validate held handles.
func buildADRestorePreflight(m adRecoveryManifest,metadata *adCoverageMetadata,streams *adRestoreStreamReview,open adStageStreamOpener)(out ADRestorePreflight,err error){
 var inventory ADSnapshotInventory
 if err:=json.Unmarshal(metadata.values["snapshot_inventory"],&inventory);err!=nil{return out,fmt.Errorf("missing authenticated snapshot inventory")}
 out.State="restore_preflight_review_required"
 out.Blockers=[]string{}
 out.SourceVolumes,out.CapturedDirectories,out.ScaffoldDirectories,err=planADRestoreTree(m.Entries)
 if err!=nil{out.Blockers=append(out.Blockers,"staging_tree_mapping_requires_review")}
 filesystem:=0
 for _,e:=range m.Entries{
  switch e.Kind{
  case "file","directory":
   filesystem++
   if _,err:=buildADRestoreBasicInfo(e);err!=nil{out.MetadataBlockedObjects++}
  case "reparse":filesystem++
  }
 }
 if out.MetadataBlockedObjects!=0{out.Blockers=append(out.Blockers,"ordinary_metadata_requires_additional_profile")}
 groups,groupErr:=planADRestoreFileGroups(m.Entries)
 if groupErr!=nil{out.Blockers=append(out.Blockers,"file_group_policy_requires_review")}else{
  out.PhysicalFiles=len(groups)
  for _,g:=range groups{out.HardLinkAliases+=len(g.Aliases)}
 }
 junctions,junctionErr:=planADRestoreJunctions(inventory,m.Entries)
 if junctionErr!=nil{out.Blockers=append(out.Blockers,"junction_mapping_requires_review")}else{
  observations:=map[string]ADJunctionObservation{}
  entries:=map[string]adManifestEntry{}
  for _,j:=range inventory.Preview.Junctions{observations[j.Path]=j}
  for _,e:=range m.Entries{entries[e.Source]=e}
  for _,j:=range junctions{
   if j.Held{out.HeldJunctions++;continue}
   out.MappedJunctions++
   if open==nil{out.JunctionMetadataBlocked++;continue}
   e:=entries[j.Source]
   src,err:=open(e)
   if err!=nil{return out,err}
   parsed,parseErr:=readADRestoreJunctionMetadata(src,e,observations[j.Source])
   closeErr:=src.Close()
   clear(parsed.security)
   if closeErr!=nil{return out,closeErr}
   if parseErr!=nil{out.JunctionMetadataBlocked++;continue}
   out.JunctionMetadataVerified++
  }
 }
 if out.HeldJunctions!=0{out.Blockers=append(out.Blockers,"dfsr_private_target_not_established")}
 if streams.writer!=nil||streams.objects!=filesystem{return out,fmt.Errorf("incomplete native stream preflight")}
 out.StreamObjects=streams.objects;out.StreamBlockedObjects=streams.blocked
 out.StreamTypes=streams.types;out.UnsupportedStreamTypes=streams.unsupported
 if streams.blocked!=0{out.Blockers=append(out.Blockers,"native_stream_type_or_name_requires_additional_profile")}
 // Source metadata compatibility is not destination restoration proof.
 if out.JunctionMetadataBlocked!=0{out.Blockers=append(out.Blockers,"junction_security_or_metadata_requires_review")}
 sort.Strings(out.Blockers)
 if len(out.Blockers)==0{out.State="restore_preflight_accounted_execution_not_authorized"}
 return out,nil
}
