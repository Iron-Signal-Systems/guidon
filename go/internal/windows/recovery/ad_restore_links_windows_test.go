// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "bytes"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "syscall"
 "testing"
)

func TestADRestoreFileGroupPlan(t *testing.T){
 a:=adRestoreFixtureMetadata("file",0x20)
 a.Source=candidateVolume+"Data\\a.txt"
 a.VolumeSerial=42;a.FileID=123;a.LinkCount=2
 a.Length=200;a.SHA256=digest([]byte("synthetic stream"));a.SizeBytes=10
 b:=a;b.Source=candidateVolume+"Other\\b.txt";b.Offset=200
 // Equal bytes alone do not make independent file IDs hard links.
 c:=a;c.Source=candidateVolume+"Data\\c.txt";c.FileID=124;c.LinkCount=1
 groups,err:=planADRestoreFileGroups([]adManifestEntry{b,c,a})
 if err!=nil||len(groups)!=2||groups[0].Primary.Source!=a.Source||len(groups[0].Aliases)!=1||groups[0].Aliases[0].Source!=b.Source||len(groups[1].Aliases)!=0{
  t.Fatalf("incorrect file groups: %+v %v",groups,err)
 }
 for _,change:=range []func(*adManifestEntry){
  func(e *adManifestEntry){e.LinkCount=3},
  func(e *adManifestEntry){e.SHA256=digest([]byte("different"))},
  func(e *adManifestEntry){e.LastWriteFiletime++},
  func(e *adManifestEntry){e.VolumeSerial++},
  func(e *adManifestEntry){e.Source=a.Source},
  func(e *adManifestEntry){e.Source=candidateVolume+"DATA\\A.TXT"},
 }{
  bad:=b;change(&bad)
  if _,err:=planADRestoreFileGroups([]adManifestEntry{a,bad});err==nil{t.Fatal("conflicting hard-link group accepted")}
 }
 if _,err:=planADRestoreFileGroups([]adManifestEntry{a});err==nil{t.Fatal("partial source hard-link group accepted")}
 // Same file ID and serial on different canonical volumes are not links.
 a.LinkCount=1;b.LinkCount=1
 b.Source="\\\\?\\Volume{22222222-2222-4222-8222-222222222222}\\Other\\b.txt"
 if a.Source[:49]==b.Source[:49]{t.Fatal("cross-volume fixture must use distinct source volumes")}
 groups,err=planADRestoreFileGroups([]adManifestEntry{a,b})
 if err!=nil||len(groups)!=2{t.Fatalf("cross-volume IDs merged: %v",err)}
}

// Native reconstruction test: restore one synthetic primary through the
// already accepted streaming primitive, then construct its other names.
// No paths or bytes from the live AD package are supplied to this test.
func TestADNativeRestoreHardLinks(t *testing.T){
 if os.Getenv("GUIDON_AD_NATIVE_RESTORE_FIXTURES")!="1"{t.Skip("explicit native restore fixture acceptance required")}
 root:=t.TempDir()
 src:=filepath.Join(root,"source.txt")
 primary:=filepath.Join(root,"primary.txt")
 dir:=filepath.Join(root,"other")
 if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
 alias1:=filepath.Join(root,"alias.txt")
 alias2:=filepath.Join(dir,"alias.txt")
 body:=[]byte("synthetic shared file")
 ads:=[]byte("synthetic shared alternate stream")
 if err:=os.WriteFile(src,body,0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(src+":guidon-test",ads,0600);err!=nil{t.Fatal(err)}
 err:=withADReadToken(func()error{
  if err:=enableADFixtureRestorePrivilege();err!=nil{return err}
  var raw bytes.Buffer
  defer func(){clear(raw.Bytes())}()
  source,err:=captureADBackupObjectAtPath(src,src,"file",&raw,1<<20)
  if err!=nil{return err}
  p,err:=syscall.UTF16PtrFromString(primary)
  if err!=nil{return err}
  h,err:=syscall.CreateFile(p,0x40000000|0x80000|0x40000|0x01000000,0,nil,syscall.CREATE_NEW,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
  if err!=nil{return err}
  _,writeErr:=restoreADOrdinaryBackupStream(h,bytes.NewReader(raw.Bytes()),source.Streams.Bytes,source.Streams.SHA256,"file")
  closeErr:=syscall.CloseHandle(h)
  if writeErr!=nil{return writeErr}
  if closeErr!=nil{return closeErr}
  if err:=createADRestoreAlias(primary,alias1,1);err!=nil{return err}
  if err:=createADRestoreAlias(primary,alias2,2);err!=nil{return err}
  if err:=createADRestoreAlias(primary,alias2,3);err==nil{return fmt.Errorf("existing alias overwritten")}
  if err:=createADRestoreAlias(primary,filepath.Join(root,"unexpected.txt"),1);err==nil{return fmt.Errorf("stale link count accepted")}
  sourceSD,err:=readADFixtureDescriptor(src)
  if err!=nil{return err}
  defer clear(sourceSD)
  var first syscall.ByHandleFileInformation
  for i,path:=range []string{primary,alias1,alias2}{
   h,info,err:=openADRestoreLinkLeaf(path)
   if err!=nil{return err}
   if err:=syscall.CloseHandle(h);err!=nil{return err}
   if i==0{first=info}
   if info.NumberOfLinks!=3||!sameADRestoreFile(first,info){return fmt.Errorf("restored names do not share one file identity")}
   sd,err:=readADFixtureDescriptor(path)
   if err!=nil{return err}
   equal:=bytes.Equal(sourceSD,sd);clear(sd)
   if !equal{return fmt.Errorf("hard-link security descriptor differs")}
   evidence,err:=captureADBackupObjectAtPath(path,path,"file",io.Discard,1<<20)
   if err!=nil{return err}
   if evidence.LinkCount!=3||evidence.Streams.SecurityStreams!=1{return fmt.Errorf("native alias stream evidence incomplete")}
  }
  return nil
 })
 if err!=nil{t.Fatal(err)}
 for _,path:=range []string{primary,alias1,alias2}{
  data,err:=os.ReadFile(path)
  if err!=nil||!bytes.Equal(data,body){t.Fatal("shared primary data mismatch",err)}
  data,err=os.ReadFile(path+":guidon-test")
  if err!=nil||!bytes.Equal(data,ads){t.Fatal("shared alternate stream mismatch",err)}
 }
 if err:=os.WriteFile(alias2,[]byte("updated through alias"),0600);err!=nil{t.Fatal(err)}
 data,err:=os.ReadFile(primary)
 if err!=nil||string(data)!="updated through alias"{t.Fatal("aliases are independent copies",err)}
 t.Log("HARD_LINK_FIXTURE_PASS names=3 physical_file_identities=1 cross_directory=true primary_data=true alternate_data=true security=true")
}
