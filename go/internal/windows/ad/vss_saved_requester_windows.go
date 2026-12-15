// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon Source Review License,
// Version 1.0, found in the repository root LICENSE file.

package ad

import (
 "crypto/sha256"
 "encoding/binary"
 "fmt"
 "path/filepath"
 "runtime"
 "syscall"
 "unsafe"
)

// SDK vsbackup.h: IVssWriterComponentsExt inherits IVssWriterComponents
// (three methods, NOT IUnknown) followed by IUnknown. On Windows amd64,
// the second base occupies the second pointer-sized field. Release must
// use that adjusted this pointer; slot 2 on the primary is GetComponent.
// SDK vswriter.h: IVssComponent inherits IUnknown normally.
type savedWriterComponents struct {
 methods *[3]uintptr
 unknown vssInterface
}

type SavedVSSComponent struct {
 WriterID,InstanceID,LogicalPath,Name string
 Type uint32
 BackupMetadataState string
 BackupMetadataUnits uint32
 BackupMetadataSHA256 string
 BackupMetadataHRESULT string
 // Explicit lab diagnostic only; never emitted by the normal verifier.
 NTDSMetadataSample string `json:",omitempty"`
 // Parsed privately; requester selection must be independently matched before reporting.
 NTDSInterpretation NTDSMetadataInterpretation `json:"-"`
}

// ExamineStoredVSSRequester loads only a previously authenticated BCD
// into an in-process backup metadata object. It does NOT initialize a
// restore, gather live metadata, import snapshots, select components,
// call BackupComplete, PreRestore or PostRestore, or touch source data.
// Microsoft documents InitializeForBackup with saved SaveAsXML metadata.
// https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-initializeforbackup
// https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-getwritercomponents
func ExamineStoredVSSRequester(raw []byte)([]SavedVSSComponent,error){
 return examineStoredVSSRequester(raw,false)
}

// ExamineStoredVSSRequesterExpirationSample is an opt-in format diagnostic.
// Only the NTDS database component's bounded printable metadata is returned.
// Both entry points privately interpret the observed grammar; this opt-in
// additionally exposes a bounded sample and never establishes eligibility.
func ExamineStoredVSSRequesterExpirationSample(raw []byte)([]SavedVSSComponent,error){
 return examineStoredVSSRequester(raw,true)
}

func examineStoredVSSRequester(raw []byte,includeSample bool)(out []SavedVSSComponent,err error){
 if unsafe.Sizeof(uintptr(0))!=8||unsafe.Offsetof(savedWriterComponents{}.unknown)!=8{
  return nil,fmt.Errorf("unsupported saved requester ABI")
 }
 if len(raw)==0||len(raw)%2!=0||len(raw)>2*adVSSMaxXMLUnits{return nil,fmt.Errorf("invalid saved requester document length")}
 units:=make([]uint16,len(raw)/2)
 defer clear(units)
 for i:=range units{units[i]=binary.LittleEndian.Uint16(raw[2*i:])}
 validated,err:=encodeADVSSXML(units)
 if err!=nil{return nil,err}
 clear(validated)
 dir,err:=systemDirectory()
 if err!=nil{return nil,err}
 ole:=syscall.NewLazyDLL(filepath.Join(dir,"ole32.dll"))
 automation:=syscall.NewLazyDLL(filepath.Join(dir,"oleaut32.dll"))
 vss:=syscall.NewLazyDLL(filepath.Join(dir,"vssapi.dll"))
 init,uninit,security:=ole.NewProc("CoInitializeEx"),ole.NewProc("CoUninitialize"),ole.NewProc("CoInitializeSecurity")
 alloc,length,free:=automation.NewProc("SysAllocStringLen"),automation.NewProc("SysStringLen"),automation.NewProc("SysFreeString")
 create:=vss.NewProc("CreateVssBackupComponentsInternal")
 for _,p:=range []*syscall.LazyProc{init,uninit,security,alloc,length,free,create}{if err:=p.Find();err!=nil{return nil,err}}
 runtime.LockOSThread()
 defer runtime.UnlockOSThread()
 hr,_,_:=init.Call(0,0)
 if err:=vssOK("saved requester CoInitializeEx",hr);err!=nil{return nil,err}
 defer uninit.Call()
 // COM security is process-wide. The verifier is a one-shot process;
 // RPC_E_TOO_LATE means it was already initialized, not that a writer
 // event is needed. Never change existing COM security.
 hr,_,_=security.Call(0,^uintptr(0),0,0,6,2,0,0,0)
 if uint32(hr)!=0x80010119{if err:=vssOK("saved requester CoInitializeSecurity",hr);err!=nil{return nil,err}}
 bstr,_,_:=alloc.Call(uintptr(unsafe.Pointer(&units[0])),uintptr(len(units)))
 runtime.KeepAlive(units)
 if bstr==0{return nil,fmt.Errorf("saved requester BSTR allocation failed")}
 defer func(){clear(unsafe.Slice((*uint16)(unsafe.Pointer(bstr)),len(units)));free.Call(bstr)}()
 var backup *vssInterface
 hr,_,_=create.Call(uintptr(unsafe.Pointer(&backup)))
 if err:=vssOK("saved requester CreateVssBackupComponents",hr);err!=nil{return nil,err}
 if backup==nil||backup.vtable==nil{return nil,fmt.Errorf("null saved backup components")}
 defer backup.release()
 hr,_,_=syscall.SyscallN(backup.vtable[vssInitializeForBackup],uintptr(unsafe.Pointer(backup)),bstr)
 if err:=vssOK("load saved Backup Components Document",hr);err!=nil{return nil,err}
 var count uint32
 hr,_,_=syscall.SyscallN(backup.vtable[3],uintptr(unsafe.Pointer(backup)),uintptr(unsafe.Pointer(&count)))
 if err:=vssOK("GetWriterComponentsCount",hr);err!=nil{return nil,err}
 if count==0||count>vssWriterLimit{return nil,fmt.Errorf("invalid saved requester writer count %d",count)}
 budget:=vssMetadataBudget{entries:65536,units:8*1024*1024}
 for i:=uint32(0);i<count;i++{
  rows,err:=readSavedWriterComponents(backup,i,length,free,&budget,includeSample)
  if err!=nil{return nil,err}
  out=append(out,rows...)
 }
 return out,nil
}

func readSavedWriterComponents(backup *vssInterface,index uint32,length,free *syscall.LazyProc,budget *vssMetadataBudget,includeSample bool)([]SavedVSSComponent,error){
 var w *savedWriterComponents
 hr,_,_:=syscall.SyscallN(backup.vtable[4],uintptr(unsafe.Pointer(backup)),uintptr(index),uintptr(unsafe.Pointer(&w)))
 if err:=vssOK("GetWriterComponents",hr);err!=nil{return nil,err}
 if w==nil||w.methods==nil||w.unknown.vtable==nil{return nil,fmt.Errorf("null writer components interface")}
 defer w.unknown.release()
 var instance,writer syscall.GUID
 hr,_,_=syscall.SyscallN(w.methods[1],uintptr(unsafe.Pointer(w)),uintptr(unsafe.Pointer(&instance)),uintptr(unsafe.Pointer(&writer)))
 if err:=vssOK("GetWriterInfo",hr);err!=nil{return nil,err}
 if instance==(syscall.GUID{})||writer==(syscall.GUID{}){return nil,fmt.Errorf("missing saved component writer identity")}
 var count uint32
 hr,_,_=syscall.SyscallN(w.methods[0],uintptr(unsafe.Pointer(w)),uintptr(unsafe.Pointer(&count)))
 if err:=vssOK("GetComponentCount",hr);err!=nil{return nil,err}
 if count==0{return nil,fmt.Errorf("empty saved writer components")}
 if err:=budget.takeEntries(count);err!=nil{return nil,err}
 out:=make([]SavedVSSComponent,0,count)
 for i:=uint32(0);i<count;i++{
  var c *vssInterface
  hr,_,_=syscall.SyscallN(w.methods[2],uintptr(unsafe.Pointer(w)),uintptr(i),uintptr(unsafe.Pointer(&c)))
  if err:=vssOK("GetComponent",hr);err!=nil{return nil,err}
  if c==nil||c.vtable==nil{return nil,fmt.Errorf("null saved component")}
  row,err:=readSavedComponent(c,length,free,budget,vssGUID(writer)==adNTDSWriterID,includeSample)
  c.release()
  if err!=nil{return nil,err}
  row.WriterID=vssGUID(writer);row.InstanceID=vssGUID(instance)
  out=append(out,row)
 }
 return out,nil
}

func readSavedComponent(c *vssInterface,length,free *syscall.LazyProc,budget *vssMetadataBudget,isNTDSWriter,includeSample bool)(out SavedVSSComponent,err error){
 out.LogicalPath,err=getVSSBSTR(c,3,"GetLogicalPath",length,free,budget,false)
 if err!=nil{return out,err}
 out.Name,err=getVSSBSTR(c,5,"GetComponentName",length,free,budget,true)
 if err!=nil{return out,err}
 hr,_,_:=syscall.SyscallN(c.vtable[4],uintptr(unsafe.Pointer(c)),uintptr(unsafe.Pointer(&out.Type)))
 if err:=vssOK("GetComponentType",hr);err!=nil{return out,err}
 if out.Type!=1&&out.Type!=2{return out,fmt.Errorf("invalid saved component type")}
 // NTDS documentation directs requesters to GetBackupMetadata;
 // its generic API page describes writer-only access. Preserve exact
 // HRESULT/absence rather than inventing an expiration or bypassing
 // a native refusal. Do not call GetBackupSucceeded before completion.
 // https://learn.microsoft.com/windows/win32/vss/in-box-vss-writers
 // https://learn.microsoft.com/windows/win32/api/vswriter/nf-vswriter-ivsscomponent-getbackupmetadata
 var b *uint16
 hr,_,_=syscall.SyscallN(c.vtable[10],uintptr(unsafe.Pointer(c)),uintptr(unsafe.Pointer(&b)))
 if b!=nil{defer free.Call(uintptr(unsafe.Pointer(b)))}
 out.BackupMetadataHRESULT=fmt.Sprintf("0x%08x",uint32(hr))
 switch uint32(hr){
 case 1:
  out.BackupMetadataState="absent"
 case 0:
  if b==nil{return out,fmt.Errorf("null backup metadata")}
  n,_,_:=length.Call(uintptr(unsafe.Pointer(b)))
  if n==0||n>32768{return out,fmt.Errorf("backup metadata outside bounds")}
  if err:=budget.takeUnits(uint32(n));err!=nil{return out,err}
  raw,err:=encodeADVSSXML(unsafe.Slice(b,int(n)))
  if err!=nil{return out,err}
  defer clear(raw)
  out.BackupMetadataUnits=uint32(n)
  out.BackupMetadataSHA256=fmt.Sprintf("sha256:%x",sha256.Sum256(raw))
  out.BackupMetadataState="present_opaque_format_unverified"
  if isNTDSWriter&&out.Type==1&&out.Name=="ntds"{
   // The caller permits interpretation only for the exact NTDS writer.
   // The diagnostic sample is independently opt-in; it is not needed for parsing.
   out.NTDSInterpretation=interpretNTDSBackupMetadata(unsafe.Slice(b,int(n)))
   if includeSample{out.NTDSMetadataSample=boundedNTDSMetadataSample(unsafe.Slice(b,int(n)))}
  }
 default:
  out.BackupMetadataState="native_getter_not_available"
 }
 return out,nil
}

// Reject control characters and unexpectedly large or non-ASCII values.
// An empty result means the diagnostic format is not supported; the
// original metadata digest and length still remain available.
func boundedNTDSMetadataSample(units []uint16)string{
 if len(units)==0||len(units)>256{return ""}
 b:=make([]byte,len(units))
 defer clear(b)
 for i,u:=range units{
  if u<0x20||u>0x7e{return ""}
  b[i]=byte(u)
 }
 return string(b)
}
