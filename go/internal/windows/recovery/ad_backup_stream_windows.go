// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"syscall"
	"unsafe"
)

// BackupRead requires a synchronous handle and a buffer larger than the
// WIN32_STREAM_ID structure, even when the parser requests fewer bytes.
// One native context is owned by one reader for one open object.
// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-backupread
type adNativeBackupReader struct {
	handle syscall.Handle
	proc *syscall.LazyProc
	context uintptr
	buffer []byte
	offset,end int
	eof,closed bool
}

func newADNativeBackupReader(handle syscall.Handle)(*adNativeBackupReader,error){
	if handle==0||handle==syscall.InvalidHandle{return nil,fmt.Errorf("invalid backup source handle")}
	proc:=kernel.NewProc("BackupRead")
	if err:=proc.Find();err!=nil{return nil,err}
	return &adNativeBackupReader{handle:handle,proc:proc,buffer:make([]byte,adBackupBufferBytes)},nil
}

func (r *adNativeBackupReader) Read(p []byte)(int,error){
	if r.closed{return 0,fmt.Errorf("backup read context closed")}
	if len(p)==0{return 0,nil}
	if r.offset==r.end{
		if r.eof{return 0,io.EOF}
		var n uint32
		ok,_,err:=r.proc.Call(uintptr(r.handle),uintptr(unsafe.Pointer(&r.buffer[0])),uintptr(len(r.buffer)),
			uintptr(unsafe.Pointer(&n)),0,1,uintptr(unsafe.Pointer(&r.context)))
		runtime.KeepAlive(r)
		if ok==0{return 0,fmt.Errorf("BackupRead: %w",err)}
		if n>uint32(len(r.buffer)){return 0,fmt.Errorf("BackupRead returned excessive byte count")}
		if n==0{r.eof=true;return 0,io.EOF}
		r.offset,r.end=0,int(n)
	}
	n:=copy(p,r.buffer[r.offset:r.end])
	r.offset+=n
	return n,nil
}

// Release native BackupRead context on both success and failure. This is
// required even after reading to EOF. The source handle is separately owned.
func (r *adNativeBackupReader) close()error{
	if r.closed{return fmt.Errorf("backup context already closed")}
	r.closed=true
	defer clear(r.buffer)
	var n uint32
	ok,_,err:=r.proc.Call(uintptr(r.handle),0,0,uintptr(unsafe.Pointer(&n)),1,1,uintptr(unsafe.Pointer(&r.context)))
	runtime.KeepAlive(r)
	if ok==0{return fmt.Errorf("BackupRead context release: %w",err)}
	return nil
}

type adCapturedObjectEvidence struct {
	OriginalPath string
	Kind string
	VolumeSerial uint32
	FileID uint64
	LinkCount uint32
	Attributes uint32
	CreationFiletime uint64
	LastAccessFiletime uint64
	LastWriteFiletime uint64
	SizeBytes uint64
	Streams adBackupStreamEvidence
	State string
}

// captureADShadowObject reads an already reviewed inventory member only.
// Its future caller must hold same-session VSS ownership, validated scope,
// protected authorization, an appropriate backup token and encrypted sink.
// No privilege is enabled here. No execution path currently calls it.
// The required ACCESS_SYSTEM_SECURITY access is never silently removed.
// Reparse points are opened as leaf objects, not followed.
// EFS requires ReadEncryptedFileRaw and is explicitly unsupported.
func captureADShadowObject(r *adShadowReader,original,kind string,dst io.Writer,maxBytes uint64)(out adCapturedObjectEvidence,err error){
	out.OriginalPath=original
	out.Kind=kind
	out.State="capture_incomplete"
	if r==nil||dst==nil||(kind!="file"&&kind!="directory"&&kind!="reparse"){
		return out,fmt.Errorf("invalid snapshot capture inputs")
	}
	root,parts,err:=r.path(original)
	if err!=nil{return out,err}
	if len(parts)==0{return out,fmt.Errorf("volume root capture not supported")}
	parent,err:=r.checkedDirectoryPath(root,parts[:len(parts)-1])
	if err!=nil{return out,err}
	path:=adJoinNative(parent,parts[len(parts)-1])
	return captureADBackupObjectAtPath(path,original,kind,dst,maxBytes)
}

// The caller of this private leaf primitive owns path validation and the
// temporary backup token. Production only reaches it through a verified
// shadow mapping; native tests use newly created synthetic fixtures.
func captureADBackupObjectAtPath(path,original,kind string,dst io.Writer,maxBytes uint64)(out adCapturedObjectEvidence,err error){
	out=adCapturedObjectEvidence{OriginalPath:original,Kind:kind,State:"capture_incomplete"}
	stage:="shadow_object_open"
	defer func(){err=wrapADShadowStage(stage,err)}()
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil{return out,err}
	// GENERIC_READ | READ_CONTROL | ACCESS_SYSTEM_SECURITY.
	handle,err:=syscall.CreateFile(p,0x80000000|0x20000|0x01000000,syscall.FILE_SHARE_READ,
		nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
	if err!=nil{return out,fmt.Errorf("open protected snapshot object: %w",err)}
	defer func(){err=errors.Join(err,syscall.CloseHandle(handle));if err!=nil{out.State="capture_incomplete"}}()
	stage="shadow_object_identity"
	var info syscall.ByHandleFileInformation
	if err:=syscall.GetFileInformationByHandle(handle,&info);err!=nil{return out,err}
	reparse:=info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT!=0
	directory:=info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY!=0
	if (kind=="reparse")!=reparse||(!reparse&&(kind=="directory")!=directory){
		return out,fmt.Errorf("snapshot object kind mismatch")
	}
	if info.FileAttributes&0x4000!=0{return out,fmt.Errorf("EFS snapshot object requires separate capture profile")}
	out.VolumeSerial=info.VolumeSerialNumber
	out.FileID=uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow)
	out.LinkCount=info.NumberOfLinks
	out.Attributes=info.FileAttributes
	out.CreationFiletime=adFiletime(info.CreationTime)
	out.LastAccessFiletime=adFiletime(info.LastAccessTime)
	out.LastWriteFiletime=adFiletime(info.LastWriteTime)
	out.SizeBytes=uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)
	if out.LinkCount==0{return out,fmt.Errorf("invalid snapshot object link count")}
	stage="shadow_object_stream_inventory"
	var expectedStreams []ADStreamObservation
	if kind!="reparse"{
		expectedStreams,err=adMetadataStreams(handle)
		if err!=nil{return out,err}
	}
	stage="shadow_object_backup_reader"
	reader,err:=newADNativeBackupReader(handle)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,reader.close());if err!=nil{out.State="capture_incomplete"}}()
	// Independently request owner, group, DACL and SACL from the very
	// same immutable shadow handle. No ACL-only fallback.
	stage="shadow_object_security_descriptor"
	expected,err:=readADFullSecurityDescriptor(handle)
	if err!=nil{return out,err}
	defer clear(expected)
	stage="shadow_object_backup_stream"
	out.Streams,err=inspectADBackupStream(reader,dst,maxBytes,kind,func(body []byte)error{
		if !bytes.Equal(body,expected){return wrapADShadowStage("shadow_object_security_comparison",fmt.Errorf("native backup security stream differs from independently observed full descriptor (stream bytes=%d, observed bytes=%d)",len(body),len(expected)))}
		return nil
	})
	if err!=nil{return out,err}
	if kind!="reparse"{
		stage="shadow_object_data_stream_comparison"
		if err:=matchADCapturedDataStreams(kind,out.SizeBytes,expectedStreams,out.Streams);err!=nil{return out,err}
	}
	out.State="backup_stream_written_coverage_unverified"
	return out,nil
}

// GetSecurityInfo returns a self-relative descriptor in a LocalFree-owned
// allocation. Exact bytes are required by this first conservative profile;
// legitimate representation differences are held for review, not ignored.
// https://learn.microsoft.com/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo
func readADFullSecurityDescriptor(handle syscall.Handle)([]byte,error){
	get:=registryAPI.NewProc("GetSecurityInfo")
	length:=registryAPI.NewProc("GetSecurityDescriptorLength")
	valid:=registryAPI.NewProc("IsValidSecurityDescriptor")
	free:=kernel.NewProc("LocalFree")
	for _,p:=range []*syscall.LazyProc{get,length,valid,free}{if err:=p.Find();err!=nil{return nil,err}}
	var descriptor unsafe.Pointer
	// SE_FILE_OBJECT=1, OWNER|GROUP|DACL|SACL_SECURITY_INFORMATION=15.
	rc,_,_:=get.Call(uintptr(handle),1,15,0,0,0,0,uintptr(unsafe.Pointer(&descriptor)))
	if descriptor!=nil{defer free.Call(uintptr(descriptor))}
	if rc!=0{return nil,fmt.Errorf("read complete shadow security descriptor: %w",syscall.Errno(rc))}
	if descriptor==nil{return nil,fmt.Errorf("null shadow security descriptor")}
	ok,_,_:=valid.Call(uintptr(descriptor))
	if ok==0{return nil,fmt.Errorf("invalid shadow security descriptor")}
	n,_,_:=length.Call(uintptr(descriptor))
	if n<20||n>1<<20{return nil,fmt.Errorf("shadow security descriptor size outside bounds")}
	body:=unsafe.Slice((*byte)(descriptor),int(n))
	if body[0]!=1||body[3]&0x80==0{return nil,fmt.Errorf("shadow security descriptor is not self-relative")}
	return append([]byte(nil),body...),nil
}

// Fixed diagnostic labels are safe for public candidate results; never
// publish raw native errors, paths, ACLs, stream names or payload bytes.
type adShadowStageError struct{ stage string; cause error }
func(e *adShadowStageError)Error()string{return e.stage+": "+e.cause.Error()}
func(e *adShadowStageError)Unwrap()error{return e.cause}
func wrapADShadowStage(stage string,err error)error{
	if err==nil{return nil}
	var existing *adShadowStageError
	if errors.As(err,&existing){return err}
	return &adShadowStageError{stage,err}
}
