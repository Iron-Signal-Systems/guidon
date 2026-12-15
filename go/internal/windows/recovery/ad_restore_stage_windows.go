// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "runtime"
 "syscall"
 "unsafe"
)

// Internal synthetic staging boundary. No executable exposes this
// function. A protected root is necessary but is NOT sufficient to
// protect restored AD data from other principals: source ACLs may grant
// access and Windows may bypass traverse checks. Real package execution
// requires independently authorized isolated storage/host custody.
const adStageRootSDDL="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// Create a new directory with the protected descriptor atomically;
// never create plaintext in a directory and repair its ACL later.
// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createdirectoryw
func createADStageRoot(path string)(err error){
 convert:=registryAPI.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
 create:=kernel.NewProc("CreateDirectoryW")
 free:=kernel.NewProc("LocalFree")
 for _,p:=range []*syscall.LazyProc{convert,create,free}{if err:=p.Find();err!=nil{return err}}
 s,err:=syscall.UTF16PtrFromString(adStageRootSDDL)
 if err!=nil{return err}
 var sd uintptr
 rc,_,e:=convert.Call(uintptr(unsafe.Pointer(s)),1,uintptr(unsafe.Pointer(&sd)),0)
 runtime.KeepAlive(s)
 if rc==0||sd==0{return fmt.Errorf("convert protected stage descriptor: %w",e)}
 defer free.Call(sd)
 type securityAttributes struct{Length uint32;Descriptor uintptr;Inherit uint32}
 sa:=securityAttributes{Descriptor:sd}
 sa.Length=uint32(unsafe.Sizeof(sa))
 p,err:=syscall.UTF16PtrFromString(path)
 if err!=nil{return err}
 rc,_,e=create.Call(uintptr(unsafe.Pointer(p)),uintptr(unsafe.Pointer(&sa)))
 runtime.KeepAlive(p);runtime.KeepAlive(&sa)
 if rc==0{return fmt.Errorf("create protected staging root: %w",e)}
 h,err:=syscall.CreateFile(p,0x20000|0x80,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
 if err!=nil{return err}
 defer func(){err=errors.Join(err,syscall.CloseHandle(h))}()
 get:=registryAPI.NewProc("GetSecurityInfo")
 if err:=get.Find();err!=nil{return err}
 var actual uintptr
 rc,_,_=get.Call(uintptr(h),1,ownerDACLInfo,0,0,0,0,uintptr(unsafe.Pointer(&actual)))
 if actual!=0{defer free.Call(actual)}
 if rc!=0||actual==0{return fmt.Errorf("observe staging root ACL: %w",syscall.Errno(rc))}
 a,err:=descriptorString(actual)
 if err!=nil{return err}
 b,err:=descriptorString(sd)
 if err!=nil{return err}
 if !sameADDestinationACL(a,b){return fmt.Errorf("protected staging root ACL mismatch")}
 return nil
}

type adStageResult struct{
 State string
 Files,Directories,Scaffolds,Aliases,Junctions int
}

// The stream opener represents a previously authenticated source range,
// not a filename. Synthetic tests supply in-memory streams. An eventual
// package adapter must retain immutable ciphertext custody and enforce
// exact range authentication; no live source lookup is allowed.
type adStageStreamOpener func(adManifestEntry)(io.ReadCloser,error)

// Restore one ordinary object, with an exact native data/security
// readback. Times are applied later, after all aliases and children.
func restoreADStageOrdinary(rootHandle syscall.Handle,path string,e adManifestEntry,open adStageStreamOpener)(err error){
 p,err:=syscall.UTF16PtrFromString(path)
 if err!=nil{return err}
 disposition:=uint32(syscall.CREATE_NEW)
 if e.Kind=="directory"{disposition=syscall.OPEN_EXISTING}
 h,err:=syscall.CreateFile(p,0x40000000|0x80|0x80000|0x40000|0x01000000,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,disposition,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
 if err!=nil{return err}
 defer func(){err=errors.Join(err,syscall.CloseHandle(h))}()
 if err:=adLocalSameVolume(rootHandle,h);err!=nil{return err}
 var info syscall.ByHandleFileInformation
 if err:=syscall.GetFileInformationByHandle(h,&info);err!=nil{return err}
 if info.FileAttributes&0x400!=0||(info.FileAttributes&0x10!=0)!=(e.Kind=="directory"){
  return fmt.Errorf("unexpected ordinary restore target")
 }
 src,err:=open(e)
 if err!=nil{return err}
 if src==nil{return fmt.Errorf("missing staged source stream")}
 defer func(){err=errors.Join(err,src.Close())}()
 _,err=restoreADOrdinaryBackupStream(h,src,e.Length,e.SHA256,e.Kind)
 return err
}

func verifyADStageOrdinary(path string,e adManifestEntry)error{
 got,err:=captureADBackupObjectAtPath(path,path,e.Kind,io.Discard,e.Length)
 if err!=nil{return err}
 if got.Streams.Bytes!=e.Length||got.Streams.SHA256!=e.SHA256||got.SizeBytes!=e.SizeBytes{
  return fmt.Errorf("staged native object bytes or security differ")
 }
 return nil
}

func withADStageMetadataHandle(path string,access uint32,fn func(syscall.Handle)error)(err error){
 p,err:=syscall.UTF16PtrFromString(path)
 if err!=nil{return err}
 h,err:=syscall.CreateFile(p,access,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
 if err!=nil{return err}
 defer func(){err=errors.Join(err,syscall.CloseHandle(h))}()
 return fn(h)
}

// Execute only a complete plan on a create-only isolated staging root.
// The caller owns the temporary restore token and trusted staging
// parent. All directory ancestors are held until the final readback.
// A failure leaves the staging tree held, never resumes or publishes it.
// This is a filesystem fixture boundary, not AD restore authorization.
func executeADStagePlan(root string,entries []adManifestEntry,inventory ADSnapshotInventory,open adStageStreamOpener)(out adStageResult,err error){
 out.State="staging_incomplete_or_held"
 plan,err:=buildADStagePlan(entries,inventory)
 if err!=nil{return out,err}
 if plan.HeldJunctions!=0{return out,fmt.Errorf("held junction prevents complete staged restoration")}
 if open==nil||!filepath.IsAbs(root)||filepath.Clean(root)!=root||len(root)<4||root[1]!=':'||root[2]!='\\'{
  return out,fmt.Errorf("ordinary isolated stage root required")
 }
 if err:=validateADRestoreJunctionRelative(root[3:]);err!=nil{return out,err}
 var handles []syscall.Handle
 defer func(){
  for i:=len(handles)-1;i>=0;i--{err=errors.Join(err,syscall.CloseHandle(handles[i]))}
  if err!=nil{out.State="staging_incomplete_or_held"}
 }()
 hold:=func(path string)error{
  h,err:=openADLocalDirectory(path)
  if err!=nil{return err}
  handles=append(handles,h)
  return adLocalSameVolume(handles[0],h)
 }
 // No source path is used here. Hold every existing ancestor from the
 // local drive root, refusing mount points and directory aliases.
 parent:=filepath.Dir(root)
 if err:=hold(root[:3]);err!=nil{return out,err}
 for p:=parent;p!=root[:3];p=filepath.Dir(p){
  if p==filepath.Dir(p){return out,fmt.Errorf("invalid stage ancestor")}
 }
 // Walk in root-to-leaf order; the earlier check bounds the ancestor chain.
 var ancestors []string
 for p:=parent;p!=root[:3];p=filepath.Dir(p){ancestors=append(ancestors,p)}
 for i:=len(ancestors)-1;i>=0;i--{if err:=hold(ancestors[i]);err!=nil{return out,err}}
 if err:=createADStageRoot(root);err!=nil{return out,err}
 if err:=hold(root);err!=nil{return out,err}
 rootHandle:=handles[len(handles)-1]
 absolute:=func(relative string)string{return filepath.Join(root,relative)}
 for _,d:=range plan.Directories{
  path:=absolute(d.Relative)
  if err:=os.Mkdir(path,0700);err!=nil{return out,err}
  if err:=hold(path);err!=nil{return out,err}
  if d.Entry==nil{out.Scaffolds++}
 }
 // First apply captured directory streams from parents to children so
 // later descendant restores can establish their own exact ACLs.
 for _,d:=range plan.Directories{
  if d.Entry==nil{continue}
  if err:=restoreADStageOrdinary(rootHandle,absolute(d.Relative),*d.Entry,open);err!=nil{return out,fmt.Errorf("directory stream restore: %w",err)}
  out.Directories++
 }
 for _,f:=range plan.Files{
  path:=absolute(f.Relative)
  if err:=restoreADStageOrdinary(rootHandle,path,f.Primary,open);err!=nil{return out,fmt.Errorf("file stream restore: %w",err)}
  if err:=verifyADStageOrdinary(path,f.Primary);err!=nil{return out,err}
  out.Files++
  for i,a:=range f.Aliases{
   if err:=createADRestoreAlias(path,absolute(a),uint32(i+1));err!=nil{return out,err}
   out.Aliases++
  }
 }
 for _,j:=range plan.Junctions{
  src,err:=open(j.Entry)
  if err!=nil{return out,err}
  if src==nil{return out,fmt.Errorf("missing staged junction stream")}
  restoreErr:=restoreADStagedJunction(root,j.Relative,j.TargetRelative,j.Entry,j.Observation,src)
  if err:=errors.Join(restoreErr,src.Close());err!=nil{return out,err}
  out.Junctions++
 }
 // Verify ordinary stream contents again after directory ACL changes
 // and alias creation. Never traverse a junction during verification.
 for _,d:=range plan.Directories{
  if d.Entry!=nil{if err:=verifyADStageOrdinary(absolute(d.Relative),*d.Entry);err!=nil{return out,err}}
 }
 for _,f:=range plan.Files{
  if err:=verifyADStageOrdinary(absolute(f.Relative),f.Primary);err!=nil{return out,err}
  h,first,err:=openADRestoreLinkLeaf(absolute(f.Relative))
  if err!=nil{return out,err}
  if err:=syscall.CloseHandle(h);err!=nil{return out,err}
  if first.NumberOfLinks!=f.Primary.LinkCount{return out,fmt.Errorf("final staged link count mismatch")}
  for _,a:=range f.Aliases{
   h,info,err:=openADRestoreLinkLeaf(absolute(a))
   if err!=nil{return out,err}
   if err:=syscall.CloseHandle(h);err!=nil{return out,err}
   if !sameADRestoreFile(first,info)||info.NumberOfLinks!=first.NumberOfLinks{return out,fmt.Errorf("final staged alias identity mismatch")}
  }
  if err:=withADStageMetadataHandle(absolute(f.Relative),0x80|0x100,func(h syscall.Handle)error{return applyADRestoreBasicInfo(h,f.Primary)});err!=nil{return out,err}
 }
 // Finish captured directory timestamps deepest-first, after all
 // descendant creation and content inspection has completed.
 for i:=len(plan.Directories)-1;i>=0;i--{
  d:=plan.Directories[i]
  if d.Entry!=nil{if err:=withADStageMetadataHandle(absolute(d.Relative),0x80|0x100,func(h syscall.Handle)error{return applyADRestoreBasicInfo(h,*d.Entry)});err!=nil{return out,err}}
 }
 for _,f:=range plan.Files{
  for _,rel:=range append([]string{f.Relative},f.Aliases...){
   if err:=withADStageMetadataHandle(absolute(rel),0x80,func(h syscall.Handle)error{return verifyADRestoreBasicInfo(h,f.Primary)});err!=nil{return out,err}
  }
 }
 for _,d:=range plan.Directories{
  if d.Entry!=nil{if err:=withADStageMetadataHandle(absolute(d.Relative),0x80,func(h syscall.Handle)error{return verifyADRestoreBasicInfo(h,*d.Entry)});err!=nil{return out,err}}
 }
 out.State="staged_filesystem_accounted_ad_recovery_unverified"
 return out,nil
}
