// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
 "encoding/binary"
 "fmt"
 "path/filepath"
 "runtime"
 "syscall"
 "unsafe"
)

// ExamineStoredVSSWriter reads a captured writer document using the Windows
// SDK metadata object. The proprietary XML schema is not parsed by Guidon.
// No backup components requester, GatherWriterMetadata, writer callbacks,
// snapshot, restore initialization or service configuration is involved.
// Callers must authenticate the saved document before invoking this API.
// https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-createvssexaminewritermetadatainternal
func ExamineStoredVSSWriter(raw []byte)(out VSSWriterObservation,err error){
 if len(raw)==0||len(raw)%2!=0||len(raw)>2*adVSSMaxXMLUnits{return out,fmt.Errorf("invalid saved writer document length")}
 units:=make([]uint16,len(raw)/2)
 defer clear(units)
 for i:=range units{units[i]=binary.LittleEndian.Uint16(raw[2*i:])}
 // Apply the same strict encoding checks as the capture side.
 validated,err:=encodeADVSSXML(units)
 if err!=nil{return out,err}
 clear(validated)
 dir,err:=systemDirectory()
 if err!=nil{return out,err}
 ole:=syscall.NewLazyDLL(filepath.Join(dir,"ole32.dll"))
 automation:=syscall.NewLazyDLL(filepath.Join(dir,"oleaut32.dll"))
 vss:=syscall.NewLazyDLL(filepath.Join(dir,"vssapi.dll"))
 init,uninit:=ole.NewProc("CoInitializeEx"),ole.NewProc("CoUninitialize")
 alloc,length,free:=automation.NewProc("SysReAllocStringLen"),automation.NewProc("SysStringLen"),automation.NewProc("SysFreeString")
 // Go uses the DLL export underlying the SDK inline function.
 create:=vss.NewProc("CreateVssExamineWriterMetadataInternal")
 for _,p:=range []*syscall.LazyProc{init,uninit,alloc,length,free,create}{if err:=p.Find();err!=nil{return out,err}}
 runtime.LockOSThread()
 defer runtime.UnlockOSThread()
 hr,_,_:=init.Call(0,0)
 if err:=vssOK("CoInitializeEx",hr);err!=nil{return out,err}
 defer uninit.Call()
 bstr,err:=allocateSavedVSSBSTR(units,alloc,length,free)
 if err!=nil{return out,err}
 defer bstr.release()
 var metadata *vssInterface
 hr,_,_=create.Call(uintptr(unsafe.Pointer(bstr.ptr)),uintptr(unsafe.Pointer(&metadata)))
 if err:=vssOK("CreateVssExamineWriterMetadata",hr);err!=nil{return out,err}
 if metadata==nil||metadata.vtable==nil{return out,fmt.Errorf("null saved writer metadata")}
 defer metadata.release()
 var instance,writer syscall.GUID
 var name *uint16
 hr,_,_=syscall.SyscallN(metadata.vtable[vssMetadataGetIdentity],uintptr(unsafe.Pointer(metadata)),uintptr(unsafe.Pointer(&instance)),uintptr(unsafe.Pointer(&writer)),uintptr(unsafe.Pointer(&name)),uintptr(unsafe.Pointer(&out.Usage)),uintptr(unsafe.Pointer(&out.Source)))
 if name!=nil{defer free.Call(uintptr(unsafe.Pointer(name)))}
 if err:=vssOK("saved writer GetIdentity",hr);err!=nil{return out,err}
 if instance==(syscall.GUID{})||writer==(syscall.GUID{}){return out,fmt.Errorf("invalid stored writer identity")}
 out.InstanceID=vssGUID(instance);out.WriterID=vssGUID(writer)
 budget:=vssMetadataBudget{entries:65536,units:8*1024*1024}
 out.Name,err=readVSSBSTR(name,length,&budget,true)
 if err!=nil{return out,err}
 hr,_,_=syscall.SyscallN(metadata.vtable[vssMetadataGetFileCounts],uintptr(unsafe.Pointer(metadata)),uintptr(unsafe.Pointer(&out.IncludeFileCount)),uintptr(unsafe.Pointer(&out.ExcludeFileCount)),uintptr(unsafe.Pointer(&out.ComponentCount)))
 if err:=vssOK("saved writer GetFileCounts",hr);err!=nil{return out,err}
 hr,_,_=syscall.SyscallN(metadata.vtable[vssMetadataGetBackupSchema],uintptr(unsafe.Pointer(metadata)),uintptr(unsafe.Pointer(&out.BackupSchema)))
 if err:=vssOK("saved writer GetBackupSchema",hr);err!=nil{return out,err}
 details,mappings,err:=readVSSRestoreContract(metadata,length,free,&budget)
 if err!=nil{return out,err}
 details.AlternateMappings,err=readVSSFileSets(metadata,vssMetadataMapping,mappings,"restore_mapping",length,free,&budget)
 if err!=nil{return out,err}
 if err:=budget.takeEntries(out.ComponentCount);err!=nil{return out,err}
 details.Components=make([]VSSComponentObservation,0,out.ComponentCount)
 for i:=uint32(0);i<out.ComponentCount;i++{
  c,err:=readVSSComponent(metadata,i,length,free,&budget)
  if err!=nil{return out,fmt.Errorf("saved component %d: %w",i,err)}
  details.Components=append(details.Components,c)
 }
 out.Details=&details
 return out,nil
}
