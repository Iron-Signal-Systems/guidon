// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "encoding/binary"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "sort"
 "strings"
 "syscall"
 "unicode/utf16"
)

const adSetReparsePoint = 0x000900a4

// Source identities are canonical manifest paths, never executable
// destination paths. The DFSR private target is intentionally held.
type adRestoreJunctionPlan struct {
 Source, Target, Role string
 Held bool
}

// Reclassify authenticated snapshot observations. Only standard SYSVOL
// aliases with a captured ordinary directory target are eligible.
func planADRestoreJunctions(inventory ADSnapshotInventory,entries []adManifestEntry)([]adRestoreJunctionPlan,error){
 c:=inventory.Preview.Boundary.Candidate
 objects:=map[string]adManifestEntry{}
 for _,e:=range entries{
  if e.Kind!="file"&&e.Kind!="directory"&&e.Kind!="reparse"{continue}
  if err:=validateADManifestPath(e.Source);err!=nil{return nil,err}
  k:=strings.ToUpper(e.Source)
  if _,ok:=objects[k];ok{return nil,fmt.Errorf("ambiguous junction manifest name")}
  objects[k]=e
 }
 seen:=map[string]bool{}
 var out []adRestoreJunctionPlan
 for _,j:=range inventory.Preview.Junctions{
  key:=strings.ToUpper(j.Path)
  e,ok:=objects[key]
  if !ok||e.Source!=j.Path||e.Kind!="reparse"||e.Attributes&(0x10|0x400)!=(0x10|0x400)||
   seen[key]||j.Tag!=adMountPointTag||j.Diagnostic!=""{return nil,fmt.Errorf("unmatched junction observation")}
  seen[key]=true
  target,err:=localADJunctionTarget(j.SubstituteName)
  if err!=nil||target!=j.TargetPath{return nil,fmt.Errorf("invalid source junction target")}
  role,state:=classifyADJunction(c,j.Path,target)
  if role!=j.Role||state!=j.State{return nil,fmt.Errorf("junction classification mismatch")}
  if role=="dfsr_private_link"{
   out=append(out,adRestoreJunctionPlan{Source:j.Path,Role:role,Held:true})
   continue
  }
  if role!="sysvol_domain_alias"&&role!="sysvol_staging_alias"{return nil,fmt.Errorf("unreviewed restore junction")}
  // Resolve only through the observed selected DFSR declaration root.
  // Never query or follow the source target on the running machine.
  mapped:=""
  for _,d:=range c.DeclaredSets{
   if d.WriterID!=adDFSRWriterClass||!d.Set.Recursive{continue}
   for _,r:=range c.RootObservations{
    if r.DeclaredPath!=d.Set.Path||r.State!="root_volume_observed"||
     !rootRelated(r.ResolvedPath,j.Path,true){continue}
    prefix:=strings.TrimRight(r.ExpandedPath,"\\")+"\\"
    if len(target)<=len(prefix)||!strings.EqualFold(target[:len(prefix)],prefix){continue}
    original:=adJoinNative(r.ResolvedPath,target[len(prefix):])
    leaf,ok:=objects[strings.ToUpper(original)]
    if !ok||leaf.Kind!="directory"||leaf.Attributes&0x400!=0{continue}
    if mapped!=""&&mapped!=leaf.Source{return nil,fmt.Errorf("ambiguous junction target mapping")}
    mapped=leaf.Source
   }
  }
  if mapped==""||mapped[:49]!=j.Path[:49]{return nil,fmt.Errorf("captured ordinary junction target absent")}
  if adRestorePathsOverlap(j.Path,mapped){return nil,fmt.Errorf("junction target overlaps alias")}
  out=append(out,adRestoreJunctionPlan{Source:j.Path,Target:mapped,Role:role})
 }
 for k,e:=range objects{if e.Kind=="reparse"&&!seen[k]{return nil,fmt.Errorf("unplanned reparse object")}}
 sort.Slice(out,func(i,j int)bool{return out[i].Source<out[j].Source})
 return out,nil
}

func adRestorePathsOverlap(a,b string)bool{
 a=strings.ToUpper(strings.TrimRight(a,"\\"))
 b=strings.ToUpper(strings.TrimRight(b,"\\"))
 return a==b||strings.HasPrefix(a,b+"\\")||strings.HasPrefix(b,a+"\\")
}

// Refuse ambiguous segments and DOS device names even in a relative path.
func validateADRestoreJunctionRelative(s string)error{
 if s==""||len(s)>32760||strings.Contains(s,"/"){return fmt.Errorf("invalid staging relative path")}
 for _,p:=range strings.Split(s,"\\"){
  if err:=validateADEntryName(p);err!=nil{return err}
  if strings.ContainsAny(p,":*?<>|\"")||strings.HasSuffix(p,".")||strings.HasSuffix(p," "){return fmt.Errorf("ambiguous staging segment")}
  for _,r:=range p{if r<32{return fmt.Errorf("control character in staging segment")}}
  base:=strings.ToUpper(strings.TrimRight(strings.SplitN(p,".",2)[0]," "))
  if base=="CON"||base=="PRN"||base=="AUX"||base=="NUL"||base=="CONIN$"||base=="CONOUT$"||
   ((strings.HasPrefix(base,"COM")||strings.HasPrefix(base,"LPT"))&&len([]rune(base))==4&&strings.ContainsRune("123456789¹²³",[]rune(base)[3])){
   return fmt.Errorf("reserved DOS staging name")
  }
 }
 return nil
}

// Build a new mount-point buffer from the reviewed STAGING target only.
// Offsets and lengths are bytes, excluding terminators.
// https://learn.microsoft.com/windows-hardware/drivers/ddi/content/ntifs/ns-ntifs-_reparse_data_buffer
func encodeADRestoreJunction(target string)([]byte,error){
 sub:="\\??\\"+target
 if got,err:=localADJunctionTarget(sub);err!=nil||got!=target{return nil,fmt.Errorf("invalid staged junction target")}
 if err:=validateADRestoreJunctionRelative(target[3:]);err!=nil{return nil,err}
 s,p:=utf16.Encode([]rune(sub)),utf16.Encode([]rune(target))
 size:=16+2*(len(s)+1+len(p)+1)
 if size>adMaxReparseData{return nil,fmt.Errorf("staged junction buffer exceeds native limit")}
 b:=make([]byte,size)
 binary.LittleEndian.PutUint32(b[:4],adMountPointTag)
 binary.LittleEndian.PutUint16(b[4:6],uint16(size-8))
 binary.LittleEndian.PutUint16(b[10:12],uint16(len(s)*2))
 binary.LittleEndian.PutUint16(b[12:14],uint16((len(s)+1)*2))
 binary.LittleEndian.PutUint16(b[14:16],uint16(len(p)*2))
 for i,u:=range s{binary.LittleEndian.PutUint16(b[16+2*i:],u)}
 for i,u:=range p{binary.LittleEndian.PutUint16(b[16+2*(len(s)+1+i):],u)}
 return b,nil
}

// Internal staging-only operation. Caller must exclusively control a new
// protected local staging tree and hold its destination authorization.
// Hold ordinary ancestors and target against deletion, refuse reparse
// traversal, and create the alias directory only if absent. No raw
// BACKUP_REPARSE_DATA payload is replayed. This is not an ACL boundary
// against a competing administrator or an arbitrary live restore API.
// https://learn.microsoft.com/windows/win32/api/winioctl/ni-winioctl-fsctl_set_reparse_point
func createADStagedJunction(root,aliasRelative,targetRelative string)error{
 return createADStagedJunctionInternal(root,aliasRelative,targetRelative,nil)
}

func createADStagedJunctionInternal(root,aliasRelative,targetRelative string,metadata *adRestoreJunctionMetadata)(err error){
 if !filepath.IsAbs(root)||filepath.Clean(root)!=root||len(root)<4||root[1]!=':'||root[2]!='\\'{
  return fmt.Errorf("ordinary local staging root required")
 }
 if err:=validateADRestoreJunctionRelative(root[3:]);err!=nil{return err}
 for _,p:=range []string{aliasRelative,targetRelative}{if err:=validateADRestoreJunctionRelative(p);err!=nil{return err}}
 if adRestorePathsOverlap(aliasRelative,targetRelative){return fmt.Errorf("staged junction overlap")}
 var handles []syscall.Handle
 defer func(){for i:=len(handles)-1;i>=0;i--{err=errors.Join(err,syscall.CloseHandle(handles[i]))}}()
 var serial uint32
 haveSerial:=false
 hold:=func(path string)error{
  p,err:=syscall.UTF16PtrFromString(path)
  if err!=nil{return err}
  h,err:=syscall.CreateFile(p,0x80,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
  if err!=nil{return err}
  handles=append(handles,h)
  var info syscall.ByHandleFileInformation
  if err:=syscall.GetFileInformationByHandle(h,&info);err!=nil{return err}
  if info.FileAttributes&0x10==0||info.FileAttributes&0x400!=0{return fmt.Errorf("staging ancestor or target is not ordinary directory")}
  if haveSerial&&serial!=info.VolumeSerialNumber{return fmt.Errorf("staging crosses a volume boundary")}
  serial=info.VolumeSerialNumber;haveSerial=true
  return nil
 }
 // Walk from drive root, not just the last component of staging.
 walk:=func(start,rel string)error{
  if rel==""{return nil}
  for _,p:=range strings.Split(rel,"\\"){
   start=filepath.Join(start,p)
   if err:=hold(start);err!=nil{return err}
  }
  return nil
 }
 if err:=hold(root[:3]);err!=nil{return err}
 if err:=walk(root[:3],root[3:]);err!=nil{return err}
 if err:=walk(root,targetRelative);err!=nil{return err}
 parent:=filepath.Dir(aliasRelative)
 if parent!="."{if err:=walk(root,parent);err!=nil{return err}}
 alias,target:=filepath.Join(root,aliasRelative),filepath.Join(root,targetRelative)
 raw,err:=encodeADRestoreJunction(target)
 if err!=nil{return err}
 if err:=os.Mkdir(alias,0700);err!=nil{return err}
 p,err:=syscall.UTF16PtrFromString(alias)
 if err!=nil{return err}
 access:=uint32(0x40000000|0x80)
 if metadata!=nil{access|=0x100|0x20000|0x40000|0x80000|0x01000000}
 h,err:=syscall.CreateFile(p,access,0,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
 if err!=nil{return err}
 defer func(){if h!=0{err=errors.Join(err,syscall.CloseHandle(h))}}()
 var info syscall.ByHandleFileInformation
 if err:=syscall.GetFileInformationByHandle(h,&info);err!=nil{return err}
 if info.FileAttributes&0x10==0||info.FileAttributes&0x400!=0||info.VolumeSerialNumber!=serial{return fmt.Errorf("invalid new alias directory")}
 if metadata!=nil{if err:=metadata.restoreSecurity(h);err!=nil{return err}}
 var n uint32
 if err:=syscall.DeviceIoControl(h,adSetReparsePoint,&raw[0],uint32(len(raw)),nil,0,&n,nil);err!=nil{return err}
 if err:=syscall.GetFileInformationByHandle(h,&info);err!=nil{return err}
 if info.FileAttributes&(0x10|0x400)!=(0x10|0x400){return fmt.Errorf("staged junction attribute missing")}
 b:=make([]byte,adMaxReparseData)
 if err:=syscall.DeviceIoControl(h,adGetReparsePoint,nil,0,&b[0],uint32(len(b)),&n,nil);err!=nil{return err}
 if n>uint32(len(b)){return fmt.Errorf("oversized junction readback")}
 got,err:=decodeADJunction(b[:n])
 if err!=nil{return err}
 if got.substitute!="\\??\\"+target||got.print!=target{return fmt.Errorf("staged junction readback mismatch")}
 if metadata!=nil{
  if err:=metadata.finalize(h);err!=nil{return err}
  // NTFS may finalize timestamps at handle close. Verify the exact
  // same leaf identity via a new no-follow handle while parents are held.
  before:=info
  closeErr:=syscall.CloseHandle(h);h=0
  if closeErr!=nil{return closeErr}
  h,err=syscall.CreateFile(p,0x80|0x20000|0x01000000,syscall.FILE_SHARE_READ,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
  if err!=nil{h=0;return err}
  if err:=syscall.GetFileInformationByHandle(h,&info);err!=nil{return err}
  if !sameADRestoreFile(before,info){return fmt.Errorf("junction leaf changed during metadata finalization")}
  if err:=metadata.verify(h);err!=nil{return err}
  if err:=syscall.DeviceIoControl(h,adGetReparsePoint,nil,0,&b[0],uint32(len(b)),&n,nil);err!=nil{return err}
  if n>uint32(len(b)){return fmt.Errorf("oversized finalized junction readback")}
  names,err:=decodeADJunction(b[:n])
  if err!=nil||names!=got{return fmt.Errorf("junction mapping changed during metadata finalization")}
 }
 return nil
}
