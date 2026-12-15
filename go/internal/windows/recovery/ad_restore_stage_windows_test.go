// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/rsa"
 "crypto/x509"
 "encoding/json"
 "time"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "testing"

 "github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADStagePlanOrder(t *testing.T){
 e:=adRestoreFixtureMetadata("file",0x20)
 e.Source=candidateVolume+"Directory\\domain\\file.txt"
 e.FileID=7;e.VolumeSerial=42;e.LinkCount=1;e.Length=200;e.SHA256=digest([]byte("fixture"))
 d:=adRestoreFixtureMetadata("directory",0x10)
 d.Source=candidateVolume+"Directory\\domain"
 // Both objects are on the same synthetic source volume.
 d.VolumeSerial=e.VolumeSerial;d.FileID=8;d.LinkCount=1
 plan,err:=buildADStagePlan([]adManifestEntry{e,d},ADSnapshotInventory{})
 if err!=nil{t.Fatal(err)}
 if len(plan.Directories)!=3||len(plan.Files)!=1||plan.Directories[0].Entry!=nil||plan.Directories[1].Entry!=nil||
 plan.Directories[2].Entry==nil||plan.Directories[2].Entry.Source!=d.Source{
  t.Fatalf("incorrect ordered directory/scaffold plan: %+v",plan)
 }
 if plan.Files[0].Relative!=plan.Directories[2].Relative+"\\file.txt"{t.Fatal("file not mapped under captured parent")}
 foreign:=d;foreign.VolumeSerial++
 if _,err:=buildADStagePlan([]adManifestEntry{e,foreign},ADSnapshotInventory{});err==nil{t.Fatal("inconsistent source volume serial accepted")}
 bad:=e;bad.Source=candidateVolume+"Directory\\domain\\file.txt\\other"
 if _,err:=buildADStagePlan([]adManifestEntry{e,d,bad},ADSnapshotInventory{});err==nil{t.Fatal("file ancestor accepted")}
}

// End-to-end native integration with synthetic data only. Source and
// destination both use a freshly created protected root, and no source
// absolute path is accepted by the staging stream opener.
func TestADNativeRestoreStaging(t *testing.T){
 if os.Getenv("GUIDON_AD_NATIVE_RESTORE_FIXTURES")!="1"{t.Skip("explicit native restore fixture acceptance required")}
 base:=t.TempDir()
 sourceRoot:=filepath.Join(base,"source")
 stageRoot:=filepath.Join(base,"restored")
 namespace:="Volume-"+candidateVolume[11:47]
 sourceTree:=filepath.Join(sourceRoot,namespace,"Directory")
 destTree:=filepath.Join(stageRoot,namespace,"Directory")
 sourceAlias:=filepath.Join(sourceTree,"sysvol","example.test")
 destAlias:=filepath.Join(destTree,"sysvol","example.test")
 t.Cleanup(func(){
  for _,p:=range []string{destAlias,sourceAlias}{
   if err:=os.Remove(p);err!=nil&&!os.IsNotExist(err){t.Error(err)}
  }
 })
 var result adStageResult
 err:=withADReadToken(func()error{
  if err:=enableADFixtureRestorePrivilege();err!=nil{return err}
  if err:=createADStageRoot(sourceRoot);err!=nil{return err}
  for _,p:=range []string{filepath.Join(sourceRoot,namespace),sourceTree,filepath.Join(sourceTree,"domain"),filepath.Join(sourceTree,"sysvol")}{
   if err:=os.Mkdir(p,0700);err!=nil{return err}
  }
  file:=filepath.Join(sourceTree,"domain","file.txt")
  if err:=os.WriteFile(file,bytes.Repeat([]byte("synthetic staged data"),40000),0600);err!=nil{return err}
  if err:=os.WriteFile(file+":guidon-test",[]byte("synthetic alternate data"),0600);err!=nil{return err}
  if err:=createADStagedJunction(sourceTree,"sysvol\\example.test","domain");err!=nil{return err}
  nativeRoot:=candidateVolume+"Directory"
  c:=ADRecoveryScopeCandidate{
   Host:ad.Identity{DomainDNS:"example.test"},
   DeclaredSets:[]ADDeclaredFileSet{{WriterID:adDFSRWriterClass,Set:ad.VSSFileSet{Path:sourceTree,Recursive:true}}},
   RootObservations:[]ADWriterPathObservation{{DeclaredPath:sourceTree,ExpandedPath:sourceTree,ResolvedPath:nativeRoot,State:"root_volume_observed"}},
   ConfiguredPaths:[]ADPathCorrelation{{Role:"dfsr_sysvol_root",Path:ADWriterPathObservation{ExpandedPath:filepath.Join(sourceTree,"domain"),ResolvedPath:nativeRoot+"\\domain",State:"root_volume_observed"}}},
  }
  var entries []adManifestEntry
  streams:=map[string][]byte{}
  defer func(){for _,b:=range streams{clear(b)}}()
  for _,x:=range []struct{relative,kind string}{
   {"","directory"},{"domain","directory"},{"sysvol","directory"},
   {"domain\\file.txt","file"},{"sysvol\\example.test","reparse"},
  }{
   path:=filepath.Join(sourceTree,x.relative)
   canonical:=nativeRoot
   if x.relative!=""{canonical+="\\"+x.relative}
   var raw bytes.Buffer
   got,err:=captureADBackupObjectAtPath(path,canonical,x.kind,&raw,4<<20)
   if err!=nil{return err}
   e:=adManifestEntry{Kind:x.kind,Source:canonical,Length:got.Streams.Bytes,SHA256:got.Streams.SHA256,
    VolumeSerial:got.VolumeSerial,FileID:got.FileID,LinkCount:got.LinkCount,Attributes:got.Attributes,
    CreationFiletime:got.CreationFiletime,LastAccessFiletime:got.LastAccessFiletime,LastWriteFiletime:got.LastWriteFiletime,SizeBytes:got.SizeBytes}
   entries=append(entries,e);streams[canonical]=raw.Bytes()
  }
  names,err:=readADJunctionAtPath(sourceAlias)
  if err!=nil{return err}
  target:=filepath.Join(sourceTree,"domain")
  j:=ADJunctionObservation{Path:nativeRoot+"\\sysvol\\example.test",Tag:adMountPointTag,SubstituteName:names.substitute,PrintName:names.print,TargetPath:target,
   Role:"sysvol_domain_alias",State:"alias_relationship_candidate_preserve_metadata"}
  inventory:=ADSnapshotInventory{Preview:ADFilePreview{Boundary:ADRecoveryBoundaryObservation{Candidate:c},Junctions:[]ADJunctionObservation{j}}}
  // Produce actual signed encrypted envelopes in memory. Reverse
  // the capture entry order to exercise authenticated seeking in the
  // coordinator's independent parent-first restore order.
  session,err:=encryptADStageFixture(entries,streams,inventory)
  if err!=nil{return err}
  defer session.close()
  entries=session.manifest.Entries
  for _,e:=range entries{
   if e.Kind!="snapshot_inventory"{continue}
   r,err:=session.open(e)
   if err!=nil{return err}
   b,err:=io.ReadAll(io.LimitReader(r,adManifestMaxBytes+1))
   closeErr:=r.Close()
   if err!=nil{return err}
   if closeErr!=nil{clear(b);return closeErr}
   err=json.Unmarshal(b,&inventory);clear(b)
   if err!=nil{return err}
  }
  open:=session.open
  // A held private target must refuse before the destination is created.
  held:=j;held.Path=nativeRoot+"\\domain\\DfsrPrivate";held.Role="dfsr_private_link";held.State="writer_private_state_review_required"
  blockedInventory:=inventory
  blockedInventory.Preview.Junctions=append([]ADJunctionObservation{j},held)
  var heldEntry adManifestEntry
  for _,e:=range entries{if e.Kind=="reparse"{heldEntry=e;break}}
  heldEntry.Source=held.Path
  blockedEntries:=append(append([]adManifestEntry(nil),entries...),heldEntry)
  blockedPath:=filepath.Join(base,"held")
  if _,err:=executeADStagePlan(blockedPath,blockedEntries,blockedInventory,open);err==nil{return fmt.Errorf("held private target accepted")}
  if _,err:=os.Lstat(blockedPath);!os.IsNotExist(err){return fmt.Errorf("held destination was created")}
  result,err=executeADStagePlan(stageRoot,entries,inventory,open)
  if err!=nil{return err}
  // Never reuse a destination, even after successful staged verification.
  if _,err:=executeADStagePlan(stageRoot,entries,inventory,open);err==nil{return fmt.Errorf("existing stage reused")}
  return nil
 })
 if err!=nil{t.Fatal(err)}
 if result.State!="staged_filesystem_accounted_ad_recovery_unverified"||result.Files!=1||result.Directories!=3||result.Scaffolds!=1||result.Junctions!=1{t.Fatalf("staging accounting: %+v",result)}
 got,err:=os.ReadFile(filepath.Join(destAlias,"file.txt"))
 if err!=nil||!bytes.Equal(got,bytes.Repeat([]byte("synthetic staged data"),40000)){t.Fatal("staged junction data mismatch",err)}
 got,err=os.ReadFile(filepath.Join(destTree,"domain","file.txt")+":guidon-test")
 if err!=nil||string(got)!="synthetic alternate data"{t.Fatal("staged alternate stream mismatch",err)}
 t.Logf("ENCRYPTED_STAGING_FIXTURE_PASS files=%d directories=%d scaffolds=%d aliases=%d junctions=%d",result.Files,result.Directories,result.Scaffolds,result.Aliases,result.Junctions)
}

 // The only plaintext here is synthetic fixture data. Use the same
 // package writer, recipient wrapping, producer signature and full
 // verification as the real capture path; no plaintext spool files.
func encryptADStageFixture(entries []adManifestEntry,streams map[string][]byte,inventory ADSnapshotInventory)(*adVerifiedRestoreRanges,error){
 key,err:=rsa.GenerateKey(rand.Reader,3072)
 if err!=nil{return nil,err}
 der,err:=x509.MarshalPKIXPublicKey(&key.PublicKey)
 if err!=nil{return nil,err}
 pub,priv,err:=ed25519.GenerateKey(rand.Reader)
 if err!=nil{return nil,err}
 defer clear(priv)
 m:=testADRecoveryManifest()
 m.Entries=nil;m.DataBytes=0;m.DataSHA256=""
 var data,manifest bytes.Buffer
 w,err:=newADPackageWriter(&data,m,der,digest(der),8<<20)
 if err!=nil{return nil,err}
 defer w.abort()
 b,err:=json.Marshal(inventory)
 if err!=nil{return nil,err}
 defer clear(b)
 if err:=w.addMetadata("snapshot_inventory","snapshot_inventory",b);err!=nil{return nil,err}
 for i:=len(entries)-1;i>=0;i--{
  e:=entries[i]
  e.Offset=0;e.Length=0;e.SHA256="";e.Declarations=[]uint32{0}
  if err:=w.add(e.Kind,e.Source,func(dst io.Writer)(adManifestEntry,error){
   return e,adEnvelopeWrite(dst,streams[e.Source])
  });err!=nil{return nil,err}
 }
 now:=time.Now().UTC()
 receipt,sig,err:=w.finish(&manifest,priv,digest(pub),digest([]byte("job pin")),digest([]byte("approval pin")),"019b0000-0000-7000-8000-000000000002",now)
 if err!=nil{return nil,err}
 return openADVerifiedRestoreRanges(bytes.NewReader(data.Bytes()),bytes.NewReader(manifest.Bytes()),int64(data.Len()),int64(manifest.Len()),receipt,sig,pub,digest(pub),digest(receipt),key,now,nil)
}
