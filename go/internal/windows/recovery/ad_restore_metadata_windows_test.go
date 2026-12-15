// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "syscall"
 "testing"
)

// Use explicit distinct 100 ns FILETIME values, not current time or
// second-rounded timestamps. These are synthetic metadata, not AD data.
func adRestoreFixtureMetadata(kind string,attrs uint32)adManifestEntry{
 return adManifestEntry{
  Kind:kind,Attributes:attrs,
  CreationFiletime:132537600001234567,
  LastAccessFiletime:132537601002345678,
  LastWriteFiletime:132537602003456789,
 }
}

func TestADRestoreBasicInfoPolicy(t *testing.T){
 e:=adRestoreFixtureMetadata("file",0x23)
 b,err:=buildADRestoreBasicInfo(e)
 if err!=nil||b.Attributes!=0x23||b.Change!=0||
 uint64(b.Creation)!=e.CreationFiletime||uint64(b.Access)!=e.LastAccessFiletime||
 uint64(b.Write)!=e.LastWriteFiletime{t.Fatalf("basic info projection %+v %v",b,err)}
 for _,bad:=range []adManifestEntry{
  adRestoreFixtureMetadata("file",0),
  adRestoreFixtureMetadata("file",0x10),
  adRestoreFixtureMetadata("directory",0x80),
  adRestoreFixtureMetadata("file",0x82),
  adRestoreFixtureMetadata("file",0x800),
  adRestoreFixtureMetadata("file",0x200),
  adRestoreFixtureMetadata("file",0x4000),
  adRestoreFixtureMetadata("reparse",0x410),
 }{
  if _,err:=buildADRestoreBasicInfo(bad);err==nil{t.Fatalf("unsupported metadata accepted: %s %#x",bad.Kind,bad.Attributes)}
 }
 for _,v:=range []uint64{0,^uint64(0),1<<63}{
  bad:=e;bad.LastAccessFiletime=v
  if _,err:=buildADRestoreBasicInfo(bad);err==nil{t.Fatal("sentinel timestamp accepted")}
 }
}

// Open only the synthetic leaf, never follow a reparse point. Close the
// writer before verifying the persisted metadata through a new handle.
func withADFixtureBasicHandle(path string,access uint32,fn func(syscall.Handle)error)(err error){
 p,err:=syscall.UTF16PtrFromString(path)
 if err!=nil{return err}
 h,err:=syscall.CreateFile(p,access,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
 if err!=nil{return err}
 defer func(){err=errors.Join(err,syscall.CloseHandle(h))}()
 return fn(h)
}

func TestADNativeRestoreBasicMetadata(t *testing.T){
 if os.Getenv("GUIDON_AD_NATIVE_RESTORE_FIXTURES")!="1"{t.Skip("explicit native restore fixture acceptance required")}
 root:=t.TempDir()
 for _,f:=range []struct{name,kind string;attrs uint32}{
  {"normal_file","file",0x80},
  {"hidden_archive_file","file",0x22},
  {"system_readonly_file","file",0x25},
  {"ordinary_directory","directory",0x10},
  {"hidden_directory","directory",0x12},
 }{
  t.Run(f.name,func(t *testing.T){
   path:=filepath.Join(root,f.name)
   if f.kind=="directory"{
    if err:=os.Mkdir(path,0700);err!=nil{t.Fatal(err)}
    // Directory timestamps are finalized after descendant creation.
    if err:=os.WriteFile(filepath.Join(path,"child.txt"),[]byte("synthetic"),0600);err!=nil{t.Fatal(err)}
   }else{
    if err:=os.WriteFile(path,[]byte("synthetic"),0600);err!=nil{t.Fatal(err)}
    if f.attrs&1!=0{
     t.Cleanup(func(){
      p,err:=syscall.UTF16PtrFromString(path)
      if err==nil{if err:=syscall.SetFileAttributes(p,0x80);err!=nil{t.Error(err)}}
     })
    }
   }
   expected:=adRestoreFixtureMetadata(f.kind,f.attrs)
   err:=withADReadToken(func()error{
    if err:=enableADFixtureRestorePrivilege();err!=nil{return err}
    if err:=withADFixtureBasicHandle(path,0x80|0x100,func(h syscall.Handle)error{
     return applyADRestoreBasicInfo(h,expected)
    });err!=nil{return err}
    return withADFixtureBasicHandle(path,0x80,func(h syscall.Handle)error{
     if err:=verifyADRestoreBasicInfo(h,expected);err!=nil{return err}
     wrong:=expected;wrong.LastWriteFiletime++
     if err:=verifyADRestoreBasicInfo(h,wrong);err==nil{return fmt.Errorf("wrong timestamp accepted")}
     return nil
    })
   })
   if err!=nil{t.Fatal(err)}
   t.Logf("BASIC_METADATA_PASS kind=%s attributes=%#x timestamps=3",f.kind,f.attrs)
  })
 }
}
