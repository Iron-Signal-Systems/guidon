// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "errors"
 "fmt"
 "os"
 "sort"
 "strings"
 "syscall"
)

// A source file ID is meaningful only within its source volume. Include
// the canonical volume GUID as well as the recorded NTFS volume serial.
// Destination IDs are freshly allocated and must not equal source IDs.
type adRestoreFileKey struct {
 Volume string
 Serial uint32
 ID uint64
}

type adRestoreFileGroup struct {
 Primary adManifestEntry
 Aliases []adManifestEntry
}

// Build deterministic groups from the fully authenticated manifest, not
// from a path-bearing BACKUP_LINK stream. Every captured alias must have
// the same bytes and shared metadata. The first profile refuses partial
// link groups; it must never invent an uncaptured name or silently split
// a linked file into independent files.
func planADRestoreFileGroups(entries []adManifestEntry)([]adRestoreFileGroup,error){
 if len(entries)==0||len(entries)>adManifestMaxEntries{return nil,fmt.Errorf("invalid restore entry count")}
 groups:=map[adRestoreFileKey][]adManifestEntry{}
 paths:=map[string]bool{}
 serials:=map[string]uint32{}
 for _,e:=range entries{
  switch e.Kind{
  case "file","directory","reparse":
  default:continue // logical metadata is not a filesystem name
  }
  if err:=validateADManifestPath(e.Source);err!=nil{return nil,err}
  name:=strings.ToUpper(e.Source)
  if paths[name]{return nil,fmt.Errorf("duplicate or ambiguous restore source name")}
  paths[name]=true
  volume:=e.Source[:49]
  if prior,ok:=serials[volume];ok&&prior!=e.VolumeSerial{return nil,fmt.Errorf("inconsistent source volume serial")}
  serials[volume]=e.VolumeSerial
  if e.Kind!="file"{continue}
  if e.FileID==0||e.LinkCount==0||e.LinkCount>1024||!validDigest(e.SHA256)||e.Length<adBackupHeaderBytes{
   return nil,fmt.Errorf("invalid source file identity or link count")
  }
  if _,err:=buildADRestoreBasicInfo(e);err!=nil{return nil,err}
  key:=adRestoreFileKey{volume,e.VolumeSerial,e.FileID}
  groups[key]=append(groups[key],e)
 }
 out:=make([]adRestoreFileGroup,0,len(groups))
 for _,members:=range groups{
  sort.Slice(members,func(i,j int)bool{return members[i].Source<members[j].Source})
  p:=members[0]
  if uint32(len(members))!=p.LinkCount{return nil,fmt.Errorf("incomplete or conflicting source hard-link group")}
  for _,a:=range members[1:]{
   if a.LinkCount!=p.LinkCount||a.Length!=p.Length||a.SHA256!=p.SHA256||
    a.SizeBytes!=p.SizeBytes||a.Attributes!=p.Attributes||
    a.CreationFiletime!=p.CreationFiletime||a.LastAccessFiletime!=p.LastAccessFiletime||a.LastWriteFiletime!=p.LastWriteFiletime{
    return nil,fmt.Errorf("source hard-link members disagree on shared metadata or stream bytes")
   }
  }
  out=append(out,adRestoreFileGroup{Primary:p,Aliases:members[1:]})
 }
 sort.Slice(out,func(i,j int)bool{return out[i].Primary.Source<out[j].Primary.Source})
 return out,nil
}

func openADRestoreLinkLeaf(path string)(syscall.Handle,syscall.ByHandleFileInformation,error){
 var info syscall.ByHandleFileInformation
 p,err:=syscall.UTF16PtrFromString(path)
 if err!=nil{return 0,info,err}
 // Deny deletion/replacement of the held leaf; never follow a reparse.
 h,err:=syscall.CreateFile(p,0x80,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,0x00200000|syscall.FILE_FLAG_BACKUP_SEMANTICS,0)
 if err!=nil{return 0,info,err}
 err=syscall.GetFileInformationByHandle(h,&info)
 if err==nil&&(info.FileAttributes&(0x10|0x400)!=0||info.NumberOfLinks==0){err=fmt.Errorf("restore hard-link leaf is not an ordinary file")}
 if err!=nil{return 0,info,errors.Join(err,syscall.CloseHandle(h))}
 return h,info,nil
}

func sameADRestoreFile(a,b syscall.ByHandleFileInformation)bool{
 return a.VolumeSerialNumber==b.VolumeSerialNumber&&a.FileIndexHigh==b.FileIndexHigh&&a.FileIndexLow==b.FileIndexLow
}

// Internal staged reconstruction only. The future coordinator must own
// the new protected staging tree and validate/hold all parent directories
// against reparse traversal or replacement before calling this function.
// The primary must already be restored and verified; aliases must not
// exist. No captured link target is accepted or replayed by BackupWrite.
// https://learn.microsoft.com/windows/win32/backup/backing-up-and-restoring-hard-links
// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-createhardlinkw
func createADRestoreAlias(primary,alias string,previousLinks uint32)(err error){
 if strings.EqualFold(primary,alias)||previousLinks==0||previousLinks>=1024{return fmt.Errorf("invalid staged hard-link request")}
 h,before,err:=openADRestoreLinkLeaf(primary)
 if err!=nil{return err}
 defer func(){err=errors.Join(err,syscall.CloseHandle(h))}()
 if before.NumberOfLinks!=previousLinks{return fmt.Errorf("unexpected staged primary link count")}
 // os.Link uses CreateHardLink on Windows. It does not replace an
 // existing name and Windows enforces same-volume ordinary file links.
 if err:=os.Link(primary,alias);err!=nil{return err}
 a,observed,err:=openADRestoreLinkLeaf(alias)
 if err!=nil{return err}
 defer func(){err=errors.Join(err,syscall.CloseHandle(a))}()
 var after syscall.ByHandleFileInformation
 if err:=syscall.GetFileInformationByHandle(h,&after);err!=nil{return err}
 if !sameADRestoreFile(before,after)||!sameADRestoreFile(after,observed)||
 after.NumberOfLinks!=previousLinks+1||observed.NumberOfLinks!=after.NumberOfLinks{
  return fmt.Errorf("staged hard-link identity or count mismatch")
 }
 return nil
}
