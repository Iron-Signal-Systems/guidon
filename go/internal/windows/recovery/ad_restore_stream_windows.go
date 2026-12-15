// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
 "encoding/binary"
 "errors"
 "fmt"
 "io"
 "runtime"
 "strings"
 "syscall"
 "unicode/utf16"
 "unsafe"
)

// Windows requires each BackupWrite buffer to exceed sizeof(WIN32_STREAM_ID).
// Reserve at least 32 bytes for the final call rather than padding the
// stream or handing the native API a tiny tail.
// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-backupwrite
const adRestoreMinChunk=32

// One bounded buffer per object. An exact previously verified object
// length determines the chunk sizes, independent of Reader fragmentation.
// Once a sink fails this object is poisoned and must never be published.
type adRestoreChunkWriter struct {
 buffer []byte
 remaining uint64
 used,calls int
 failed bool
 emit func([]byte)error
}

func newADRestoreChunkWriter(length uint64,emit func([]byte)error)(*adRestoreChunkWriter,error){
 if length<adRestoreMinChunk||length>adEnvelopeMaxBytes||emit==nil{return nil,fmt.Errorf("invalid restore stream length or sink")}
 return &adRestoreChunkWriter{buffer:make([]byte,adBackupBufferBytes),remaining:length,emit:emit},nil
}

func(w *adRestoreChunkWriter)target()int{
 if w.remaining<=adBackupBufferBytes{return int(w.remaining)}
 tail:=w.remaining-adBackupBufferBytes
 if tail<adRestoreMinChunk{return adBackupBufferBytes-adRestoreMinChunk}
 return adBackupBufferBytes
}

func(w *adRestoreChunkWriter)Write(p []byte)(int,error){
 if w.failed||uint64(len(p))>w.remaining-uint64(w.used){w.failed=true;return 0,fmt.Errorf("restore stream exceeds exact object range")}
 n:=0
 for len(p)>0{
  target:=w.target()
  take:=copy(w.buffer[w.used:target],p)
  w.used+=take;n+=take;p=p[take:]
  if w.used==target{
   if err:=w.emit(w.buffer[:w.used]);err!=nil{w.failed=true;return n,err}
   w.calls++
   w.remaining-=uint64(w.used)
   clear(w.buffer[:w.used]);w.used=0
  }
 }
 return n,nil
}

func(w *adRestoreChunkWriter)finish()error{
 if w.failed||w.remaining!=0||w.used!=0{return fmt.Errorf("restore object incomplete or poisoned")}
 return nil
}

// The first supported restore profile accepts ordinary file/directory
// data, named $DATA streams and security descriptors. Hard links,
// junctions, EA, object IDs, sparse blocks and other native stream types
// need separate, explicitly mapped reconstruction. Never replay a link
// stream or a path-bearing alternate stream into a native destination.
func adOrdinaryRestoreStreamPolicy(id uint32,raw []byte)error{
 switch id{
 case adBackupData,adBackupSecurity:
  if len(raw)!=0{return fmt.Errorf("unexpected named ordinary restore stream")}
 case adBackupAlternateData:
  u:=make([]uint16,len(raw)/2)
  for i:=range u{u[i]=binary.LittleEndian.Uint16(raw[2*i:])}
  name:=string(utf16.Decode(u))
  if !strings.HasPrefix(name,":")||!strings.HasSuffix(name,":$DATA")||len(name)<=len("::$DATA"){
   return fmt.Errorf("unsupported alternate restore stream")
  }
  leaf:=name[1:len(name)-len(":$DATA")]
  if strings.ContainsAny(leaf,"\\/:*?<>|\"")||leaf=="."||leaf==".."{return fmt.Errorf("unsafe alternate restore stream name")}
  for _,r:=range leaf{if r<32{return fmt.Errorf("control character in restore stream name")}}
 default:return fmt.Errorf("native stream type %d requires separate restore profile",id)
 }
 return nil
}

// This internal primitive has no path or privilege API. The future caller
// must hold an authorized, newly created ordinary destination handle and
// have independently authenticated the complete package BEFORE writing.
// Failure may leave partial bytes; no caller may promote such an object.
// Never use it on the live AD filesystem. Native tests use synthetic data.
func restoreADOrdinaryBackupStream(h syscall.Handle,src io.Reader,length uint64,expectedDigest,kind string)(calls int,err error){
 if h==0||h==syscall.InvalidHandle||src==nil||!validDigest(expectedDigest)||(kind!="file"&&kind!="directory"){return 0,fmt.Errorf("invalid ordinary restore inputs")}
 proc:=kernel.NewProc("BackupWrite")
 if err:=proc.Find();err!=nil{return 0,err}
 var context uintptr
 started:=false
 defer func(){
  if !started{return}
  var n uint32
  rc,_,e:=proc.Call(uintptr(h),0,0,uintptr(unsafe.Pointer(&n)),1,1,uintptr(unsafe.Pointer(&context)))
  if rc==0{err=errors.Join(err,fmt.Errorf("release native restore context: %w",e))}
 }()
 w,err:=newADRestoreChunkWriter(length,func(p []byte)error{
  started=true
  var n uint32
  rc,_,e:=proc.Call(uintptr(h),uintptr(unsafe.Pointer(&p[0])),uintptr(len(p)),uintptr(unsafe.Pointer(&n)),0,1,uintptr(unsafe.Pointer(&context)))
  runtime.KeepAlive(p)
  if rc==0{return fmt.Errorf("native BackupWrite: %w",e)}
  if n!=uint32(len(p)){return fmt.Errorf("native BackupWrite short write")}
  return nil
 })
 if err!=nil{return 0,err}
 defer clear(w.buffer)
 evidence,err:=inspectADBackupStreamWithPolicy(src,w,length,kind,nil,adOrdinaryRestoreStreamPolicy)
 if err!=nil{return w.calls,err}
 if evidence.Bytes!=length||evidence.SHA256!=expectedDigest{return w.calls,fmt.Errorf("restored stream differs from authenticated object identity")}
 if err:=w.finish();err!=nil{return w.calls,err}
 return w.calls,nil
}
