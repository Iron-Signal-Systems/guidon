// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "fmt"
 "runtime"
 "syscall"
 "unsafe"
)

// Only ordinary NTFS attributes that can be set using FileBasicInfo.
// Compression, encryption, sparse storage, reparse and offline state
// require separate restore profiles. Directory identity is checked but
// is never changed by this routine.
const adRestoreMutableAttributes uint32 = 0x1|0x2|0x4|0x20|0x2000 // read-only, hidden, system, archive, not content indexed
const adRestoreDirectoryAttribute uint32 = 0x10
const adRestoreNormalAttribute uint32 = 0x80

// Native FILE_BASIC_INFO: four LARGE_INTEGERs, DWORD and alignment.
// The manifest does not contain ChangeTime (NTFS metadata change time).
// Zero leaves that field unchanged; do not invent a source value.
// https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-file_basic_info
type adRestoreBasicInfo struct {
 Creation,Access,Write,Change int64
 Attributes uint32
 Padding uint32
}

func buildADRestoreBasicInfo(e adManifestEntry)(adRestoreBasicInfo,error){
 var b adRestoreBasicInfo
 if e.Kind!="file"&&e.Kind!="directory"{return b,fmt.Errorf("unsupported basic metadata object kind")}
 a:=e.Attributes
 if a==0||a & ^(adRestoreMutableAttributes|adRestoreDirectoryAttribute|adRestoreNormalAttribute)!=0||
 (a&adRestoreDirectoryAttribute!=0)!=(e.Kind=="directory")||
 (a&adRestoreNormalAttribute!=0&&a!=adRestoreNormalAttribute){
  return b,fmt.Errorf("unsupported or inconsistent restore attributes %#x",a)
 }
 // Refuse special sentinel values; they mean do not change a timestamp,
 // not an exact timestamp restoration.
 for _,v:=range []uint64{e.CreationFiletime,e.LastAccessFiletime,e.LastWriteFiletime}{
  if v==0||v>1<<63-1{return b,fmt.Errorf("unsupported restore FILETIME")}
 }
 b.Creation=int64(e.CreationFiletime)
 b.Access=int64(e.LastAccessFiletime)
 b.Write=int64(e.LastWriteFiletime)
 b.Attributes=a & adRestoreMutableAttributes
 if b.Attributes==0{b.Attributes=adRestoreNormalAttribute}
 return b,nil
}

// Apply the authenticated manifest metadata only on an already opened,
// newly reconstructed object, after data, streams and security verification.
// The caller must hold FILE_WRITE_ATTRIBUTES and must finalize directory
// metadata after restoring descendants. This primitive does not open paths,
// grant privileges, or overwrite an existing live file.
func applyADRestoreBasicInfo(h syscall.Handle,e adManifestEntry)error{
 if h==0||h==syscall.InvalidHandle{return fmt.Errorf("invalid restore metadata handle")}
 b,err:=buildADRestoreBasicInfo(e)
 if err!=nil{return err}
 var before syscall.ByHandleFileInformation
 if err:=syscall.GetFileInformationByHandle(h,&before);err!=nil{return err}
 if before.FileAttributes&0x400!=0||
 (before.FileAttributes&adRestoreDirectoryAttribute!=0)!=(e.Kind=="directory")||
 before.FileAttributes & ^(adRestoreMutableAttributes|adRestoreDirectoryAttribute|adRestoreNormalAttribute)!=0{
  return fmt.Errorf("restore metadata target is not an ordinary supported object")
 }
 return setADRestoreBasicInfo(h,b)
}

// Shared handle-only setter. The caller validates the object type and
// attributes before reaching this native boundary.
func setADRestoreBasicInfo(h syscall.Handle,b adRestoreBasicInfo)error{
 if unsafe.Sizeof(b)!=40||unsafe.Offsetof(b.Attributes)!=32{return fmt.Errorf("unsupported FILE_BASIC_INFO ABI")}
 proc:=kernel.NewProc("SetFileInformationByHandle")
 if err:=proc.Find();err!=nil{return err}
 rc,_,nativeErr:=proc.Call(uintptr(h),0,uintptr(unsafe.Pointer(&b)),unsafe.Sizeof(b)) // FileBasicInfo=0
 runtime.KeepAlive(&b)
 if rc==0{return fmt.Errorf("set restored FileBasicInfo: %w",nativeErr)}
 return nil
}

// Verify after the writing handle has closed, using a metadata-only
// handle to the same object. File IDs and volume serials are intentionally
// not compared with the source: newly allocated NTFS objects have new IDs.
// https://learn.microsoft.com/windows/win32/sysinfo/file-times
func verifyADRestoreBasicInfo(h syscall.Handle,e adManifestEntry)error{
 if h==0||h==syscall.InvalidHandle{return fmt.Errorf("invalid restore metadata verification handle")}
 if _,err:=buildADRestoreBasicInfo(e);err!=nil{return err}
 var info syscall.ByHandleFileInformation
 if err:=syscall.GetFileInformationByHandle(h,&info);err!=nil{return err}
 if info.FileAttributes!=e.Attributes{return fmt.Errorf("restored attributes mismatch: got %#x want %#x",info.FileAttributes,e.Attributes)}
 if adFiletime(info.CreationTime)!=e.CreationFiletime{return fmt.Errorf("restored creation time mismatch")}
 if adFiletime(info.LastAccessTime)!=e.LastAccessFiletime{return fmt.Errorf("restored access time mismatch")}
 if adFiletime(info.LastWriteTime)!=e.LastWriteFiletime{return fmt.Errorf("restored write time mismatch")}
 return nil
}
