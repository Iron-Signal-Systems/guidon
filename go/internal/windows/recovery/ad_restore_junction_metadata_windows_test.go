// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "bytes"
 "fmt"
 "os"
 "path/filepath"
 "syscall"
 "testing"
)

func TestADRestoreJunctionMetadataPolicy(t *testing.T){
 e:=adRestoreFixtureMetadata("reparse",0x412)
 e.Source=candidateVolume+"SYSVOL\\sysvol\\example.test"
 target:="D:\\SYSVOL\\domain"
 j:=ADJunctionObservation{Path:e.Source,Tag:adMountPointTag,SubstituteName:"\\??\\"+target,PrintName:target,TargetPath:target,Role:"sysvol_domain_alias",State:"alias_relationship_candidate_preserve_metadata"}
 sd:=make([]byte,20);sd[0]=1;sd[3]=0x80
 security:=adTestBackupStream(adBackupSecurity,nil,sd)
 rp,err:=encodeADRestoreJunction(target)
 if err!=nil{t.Fatal(err)}
 raw:=append(append([]byte(nil),security...),adTestBackupStream(adBackupReparse,nil,rp)...)
 e.Length=uint64(len(raw));e.SHA256=digest(raw)
 m,err:=readADRestoreJunctionMetadata(bytes.NewReader(raw),e,j)
 if err!=nil||!bytes.Equal(m.security,security){t.Fatalf("junction metadata parse: %v",err)}
 clear(m.security)
 // The original reparse body must never be included in the restore
 // security stream. A different authenticated relationship is refused.
 wrong:=j;wrong.PrintName="different"
 if _,err:=readADRestoreJunctionMetadata(bytes.NewReader(raw),e,wrong);err==nil{t.Fatal("mismatched source reparse accepted")}
 wrong=j;wrong.SubstituteName="\\??\\D:\\different";wrong.TargetPath="D:\\different"
 if _,err:=readADRestoreJunctionMetadata(bytes.NewReader(raw),e,wrong);err==nil{t.Fatal("foreign source target accepted")}
 changed:=append([]byte(nil),raw...);changed[len(changed)-1]^=1
 if _,err:=readADRestoreJunctionMetadata(bytes.NewReader(changed),e,j);err==nil{t.Fatal("tampered source stream accepted")}
 if _,err:=readADRestoreJunctionMetadata(bytes.NewReader(raw[:len(raw)-1]),e,j);err==nil{t.Fatal("truncated junction accepted")}
 held:=j;held.Role="dfsr_private_link"
 if err:=restoreADStagedJunction("","","",e,held,bytes.NewReader(raw));err==nil{t.Fatal("private junction accepted")}
}

// Real BackupRead of a synthetic source junction, followed by native
// reconstruction against a different ordinary target. No package data,
// live AD path or actual source target is used as a restore destination.
func TestADNativeRestoreJunctionMetadata(t *testing.T){
 if os.Getenv("GUIDON_AD_NATIVE_RESTORE_FIXTURES")!="1"{t.Skip("explicit native restore fixture acceptance required")}
 root:=t.TempDir()
 for _,name:=range []string{"original-target","restored-target"}{
  if err:=os.Mkdir(filepath.Join(root,name),0700);err!=nil{t.Fatal(err)}
  if err:=os.WriteFile(filepath.Join(root,name,"sentinel.txt"),[]byte(name),0600);err!=nil{t.Fatal(err)}
 }
 sourcePath:=filepath.Join(root,"source-alias")
 destPath:=filepath.Join(root,"restored-alias")
 // The cleanup removes the reparse leaf, never its target. Register
 // before native calls so a partially constructed alias is also held
 // to safe fixture cleanup.
 t.Cleanup(func(){
  for _,p:=range []string{destPath,sourcePath}{
   if err:=os.Remove(p);err!=nil&&!os.IsNotExist(err){t.Error(err)}
  }
 })
 if err:=createADStagedJunction(root,"source-alias","original-target");err!=nil{t.Fatal(err)}
 err:=withADReadToken(func()error{
  if err:=enableADFixtureRestorePrivilege();err!=nil{return err}
  sourceMeta:=adRestoreFixtureMetadata("reparse",0x412)
  basic,err:=buildADRestoreJunctionBasicInfo(sourceMeta)
  if err!=nil{return err}
  // Give the source leaf known non-default attributes and timestamps.
  if err:=withADFixtureBasicHandle(sourcePath,0x80|0x100,func(h syscall.Handle)error{
   return setADRestoreBasicInfo(h,basic)
  });err!=nil{return err}
  var raw bytes.Buffer
  defer func(){clear(raw.Bytes())}()
  source,err:=captureADBackupObjectAtPath(sourcePath,sourcePath,"reparse",&raw,adRestoreJunctionMaxBytes)
  if err!=nil{return err}
  names,err:=readADJunctionAtPath(sourcePath)
  if err!=nil{return err}
  e:=adManifestEntry{Kind:"reparse",Source:candidateVolume+"SYSVOL\\sysvol\\example.test",
   Length:source.Streams.Bytes,SHA256:source.Streams.SHA256,Attributes:source.Attributes,
   CreationFiletime:source.CreationFiletime,LastAccessFiletime:source.LastAccessFiletime,LastWriteFiletime:source.LastWriteFiletime}
  j:=ADJunctionObservation{Path:e.Source,Tag:adMountPointTag,SubstituteName:names.substitute,PrintName:names.print,
   TargetPath:filepath.Join(root,"original-target"),Role:"sysvol_domain_alias",State:"alias_relationship_candidate_preserve_metadata"}
  if err:=restoreADStagedJunction(root,"restored-alias","restored-target",e,j,bytes.NewReader(raw.Bytes()));err!=nil{return err}
  got,err:=readADJunctionAtPath(destPath)
  if err!=nil||got.substitute!="\\??\\"+filepath.Join(root,"restored-target")||got.substitute==names.substitute{
   return fmt.Errorf("restored junction target not remapped: %v",err)
  }
  return nil
 })
 if err!=nil{t.Fatal(err)}
 for _,v:=range []struct{path,want string}{
  {sourcePath,"original-target"},{destPath,"restored-target"},
 }{
  b,err:=os.ReadFile(filepath.Join(v.path,"sentinel.txt"))
  if err!=nil||string(b)!=v.want{t.Fatal("junction mapping sentinel mismatch",err)}
 }
 t.Log("JUNCTION_METADATA_FIXTURE_PASS security=exact timestamps=3 attributes=exact original_target_replayed=false")
}
