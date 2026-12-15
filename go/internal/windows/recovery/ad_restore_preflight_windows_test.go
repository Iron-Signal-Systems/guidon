// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "bytes"
 "encoding/json"
 "io"
 "github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
 "testing"
)

func TestADRestoreTreePreflight(t *testing.T){
 root:=candidateVolume
 rows:=[]adManifestEntry{
  {Kind:"file",Source:root+"Windows\\NTDS\\ntds.dit"},
  {Kind:"directory",Source:root+"Windows\\NTDS"},
  {Kind:"directory",Source:root+"SYSVOL"},
  {Kind:"reparse",Source:root+"SYSVOL\\alias"},
 }
 v,d,s,err:=planADRestoreTree(rows)
 if err!=nil||v!=1||d!=2||s!=2{t.Fatalf("staging tree volumes=%d dirs=%d scaffold=%d err=%v",v,d,s,err)}
 for _,row:=range []adManifestEntry{
  {Kind:"file",Source:root+"SYSVOL\\alias\\child"},
  {Kind:"file",Source:root+"windows\\other"},
  {Kind:"file",Source:root+"Windows"},
  {Kind:"file",Source:root+"NUL.txt"},
 }{
  bad:=append(append([]adManifestEntry(nil),rows...),row)
  if _,_,_,err:=planADRestoreTree(bad);err==nil{t.Fatal("unsafe tree accepted")}
 }
}

func TestADRestoreStreamPreflight(t *testing.T){
 security:=adTestBackupStream(adBackupSecurity,nil,make([]byte,20))
 raw:=append(append([]byte(nil),security...),adTestBackupStream(adBackupData,nil,bytes.Repeat([]byte{3},adBackupBufferBytes+17))...)
 // An unsupported EA is counted and held, not executed or silently skipped.
 unsupported:=append(append([]byte(nil),security...),adTestBackupStream(2,nil,[]byte{1,2,3})...)
 var r adRestoreStreamReview
 defer r.abort()
 for i,b:=range [][]byte{raw,unsupported}{
  e:=adManifestEntry{Kind:"file",Source:[]string{"first","second"}[i],Length:uint64(len(b)),SHA256:digest(b)}
  for off:=0;off<len(b);{
   end:=off+997;if end>len(b){end=len(b)}
   if err:=r.consume(e,b[off:end]);err!=nil{t.Fatal(err)}
   off=end
  }
 }
 if r.writer!=nil||r.objects!=2||r.blocked!=1||r.types[adBackupSecurity]!=2||
  r.types[adBackupData]!=1||r.unsupported[2]!=1{t.Fatalf("incorrect native stream census: %+v",r)}
 // Test an incomplete parser and explicit cancellation. Both must join
 // the parser rather than leak a goroutine or publish partial evidence.
 bad:=raw[:len(raw)-1]
 e:=adManifestEntry{Kind:"file",Source:"truncated",Length:uint64(len(bad)),SHA256:digest(bad)}
 if err:=r.consume(e,bad);err==nil{t.Fatal("truncated stream accepted")}
 r.abort()
 e.Source="cancelled";e.Length=uint64(len(raw));e.SHA256=digest(raw)
 if err:=r.consume(e,raw[:7]);err!=nil{t.Fatal(err)}
 r.abort()
 if r.writer!=nil||r.done!=nil||r.objects!=2{t.Fatal("aborted stream produced evidence")}
}


// Exercise the actual preflight junction metadata decision, including
// the distinction between compatible SYSVOL aliases and a held private
// relationship. This fixture contains no live source data.
func TestADRestorePreflightJunctionMetadata(t *testing.T){
 root:=candidateVolume+"Directory"
 dos:="D:\\Directory"
 c:=ADRecoveryScopeCandidate{
  Host:ad.Identity{DomainDNS:"example.test"},
  DeclaredSets:[]ADDeclaredFileSet{{WriterID:adDFSRWriterClass,Set:ad.VSSFileSet{Path:dos,Recursive:true}}},
  RootObservations:[]ADWriterPathObservation{{DeclaredPath:dos,ExpandedPath:dos,ResolvedPath:root,State:"root_volume_observed"}},
  ConfiguredPaths:[]ADPathCorrelation{{Role:"dfsr_sysvol_root",Path:ADWriterPathObservation{ExpandedPath:dos+"\\domain",ResolvedPath:root+"\\domain",State:"root_volume_observed"}}},
 }
 var entries []adManifestEntry
 var observations []ADJunctionObservation
 raw:=map[string][]byte{}
 for _,v:=range []struct{path,target string}{
  {"sysvol\\example.test",dos+"\\domain"},
  {"staging areas\\example.test",dos+"\\staging\\domain"},
  {"domain\\DfsrPrivate","D:\\System Volume Information\\DFSR\\Private\\other"},
 }{
  path:=root+"\\"+v.path
  role,state:=classifyADJunction(c,path,v.target)
  j:=ADJunctionObservation{Path:path,Tag:adMountPointTag,TargetPath:v.target,SubstituteName:"\\??\\"+v.target,PrintName:v.target,Role:role,State:state}
  observations=append(observations,j)
  rp,err:=encodeADRestoreJunction(v.target)
  if err!=nil{t.Fatal(err)}
  sd:=make([]byte,20);sd[0]=1;sd[3]=0x80
  b:=append(adTestBackupStream(adBackupSecurity,nil,sd),adTestBackupStream(adBackupReparse,nil,rp)...)
  e:=adRestoreFixtureMetadata("reparse",0x410)
  e.Source=path;e.Length=uint64(len(b));e.SHA256=digest(b)
  entries=append(entries,e);raw[path]=b
 }
 for _,rel:=range []string{"domain","staging\\domain"}{
  e:=adRestoreFixtureMetadata("directory",0x10);e.Source=root+"\\"+rel
  entries=append(entries,e)
 }
 inventory:=ADSnapshotInventory{Preview:ADFilePreview{Boundary:ADRecoveryBoundaryObservation{Candidate:c},Junctions:observations}}
 b,err:=json.Marshal(inventory)
 if err!=nil{t.Fatal(err)}
 metadata:=adCoverageMetadata{values:map[string][]byte{"snapshot_inventory":b}}
 review:=adRestoreStreamReview{objects:len(entries)}
 opens:=0
 open:=func(e adManifestEntry)(io.ReadCloser,error){
  opens++
  return io.NopCloser(bytes.NewReader(raw[e.Source])),nil
 }
 m:=adRecoveryManifest{Entries:entries}
 out,err:=buildADRestorePreflight(m,&metadata,&review,open)
 if err!=nil||opens!=2||out.MappedJunctions!=2||out.HeldJunctions!=1||
 out.JunctionMetadataVerified!=2||out.JunctionMetadataBlocked!=0||len(out.Blockers)!=1||
 out.Blockers[0]!="dfsr_private_target_not_established"{t.Fatalf("junction preflight %+v opens=%d err=%v",out,opens,err)}
 // Missing exact metadata reader cannot be interpreted as compatibility.
 out,err=buildADRestorePreflight(m,&metadata,&review,nil)
 if err!=nil||out.JunctionMetadataBlocked!=2||out.JunctionMetadataVerified!=0||len(out.Blockers)!=2{
  t.Fatalf("unverified junction metadata accepted: %+v %v",out,err)
 }
}
