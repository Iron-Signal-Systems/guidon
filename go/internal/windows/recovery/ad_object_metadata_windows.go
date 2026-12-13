// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	adMetadataMaxObjects=16384
	adMetadataMaxBuffer=1<<20
	adMetadataMaxStreams=4096
	adMetadataTotalStreams=65536
	adMetadataTotalNameBytes=16<<20
)

// ADStreamObservation contains names and sizes, not the stream bytes.
type ADStreamObservation struct {
	Name string `json:"name"`
	SizeBytes uint64 `json:"size_bytes"`
	AllocationBytes uint64 `json:"allocation_bytes"`
}

// ADObjectMetadata is a live no-follow leaf observation. The descriptor
// digest covers owner, group and DACL only, not SACL or full backup metadata.
type ADObjectMetadata struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	Attributes uint32 `json:"attributes"`
	VolumeSerial uint32 `json:"volume_serial"`
	FileID uint64 `json:"file_id"`
	LinkCount uint32 `json:"link_count"`
	CreationFiletime uint64 `json:"creation_filetime"`
	LastAccessFiletime uint64 `json:"last_access_filetime"`
	LastWriteFiletime uint64 `json:"last_write_filetime"`
	SizeBytes uint64 `json:"size_bytes"`
	SecurityDescriptorSHA256 string `json:"security_descriptor_sha256,omitempty"`
	SecurityState string `json:"security_state"`
	Streams []ADStreamObservation `json:"streams,omitempty"`
	StreamState string `json:"stream_state"`
	State string `json:"state"`
	Diagnostic string `json:"diagnostic,omitempty"`
}

// ADMetadataPreview has no capture authority. Actual security descriptors,
// SACLs, streams, EAs and reparse payloads must be preserved during capture.
type ADMetadataPreview struct {
	ObservedUTC time.Time `json:"observed_utc"`
	FilePreview ADFilePreview `json:"file_preview"`
	Objects []ADObjectMetadata `json:"objects"`
	State string `json:"state"`
	SACLState string `json:"sacl_state"`
	CoverageState string `json:"coverage_state"`
	CaptureState string `json:"capture_state"`
}

func adFiletime(f syscall.Filetime) uint64 {return uint64(f.HighDateTime)<<32|uint64(f.LowDateTime)}

// FILE_STREAM_INFO starts with two DWORDs and two LARGE_INTEGERs.
// NextEntryOffset is relative to the current record. Last record has zero
// offset; unused tail capacity is not interpreted as another record.
// https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-file_stream_info
func decodeADStreamInfo(b []byte)([]ADStreamObservation,error){
	out:=make([]ADStreamObservation,0)
	seen:=map[string]bool{}
	if len(b)>adMetadataMaxBuffer{return nil,fmt.Errorf("stream buffer limit exceeded")}
	for pos:=0;;{
		if len(out)>=adMetadataMaxStreams || len(b)-pos<24{return nil,fmt.Errorf("invalid stream record or count")}
		r:=b[pos:]
		next,n:=int(binary.LittleEndian.Uint32(r[:4])),int(binary.LittleEndian.Uint32(r[4:8]))
		if n<2 || n%2!=0 || n>len(r)-24 || n>65536{return nil,fmt.Errorf("invalid stream name length")}
		if next!=0 && (next%8!=0 || next<24+n || next>len(r)-24){return nil,fmt.Errorf("invalid stream record offset")}
		size,allocation:=binary.LittleEndian.Uint64(r[8:16]),binary.LittleEndian.Uint64(r[16:24])
		if size>1<<63-1 || allocation>1<<63-1{return nil,fmt.Errorf("invalid stream size")}
		units:=make([]uint16,n/2)
		for i:=range units{
			u:=binary.LittleEndian.Uint16(r[24+2*i:])
			if u==0{return nil,fmt.Errorf("embedded NUL in stream name")}
			units[i]=u
		}
		for i:=0;i<len(units);i++{
			u:=units[i]
			if u>=0xd800 && u<=0xdbff{
				if i+1>=len(units)||units[i+1]<0xdc00||units[i+1]>0xdfff{return nil,fmt.Errorf("invalid stream UTF-16")}
				i++
			}else if u>=0xdc00&&u<=0xdfff{return nil,fmt.Errorf("invalid stream UTF-16")}
		}
		name:=string(utf16.Decode(units))
		if !strings.HasPrefix(name,":") || strings.ContainsAny(name,"\\/") || seen[name]{return nil,fmt.Errorf("invalid or duplicate stream name")}
		seen[name]=true
		out=append(out,ADStreamObservation{name,size,allocation})
		if next==0{break}
		pos+=next
	}
	sort.Slice(out,func(i,j int)bool{return out[i].Name<out[j].Name})
	return out,nil
}

// Only metadata access is requested. No GENERIC_READ, stream open, backup
// privilege enablement, or file-content read is performed.
func inspectADObjectMetadata(path,kind string)(out ADObjectMetadata,err error){
	out=ADObjectMetadata{Path:path,Kind:kind,SecurityState:"not_observed",StreamState:"not_observed",State:"metadata_review_required"}
	if _,err:=guidRoot(path);err!=nil{return out,err}
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil{return out,err}
	handle,err:=syscall.CreateFile(p,0x20000|0x80,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,syscall.CloseHandle(handle))}()
	var info syscall.ByHandleFileInformation
	if err:=syscall.GetFileInformationByHandle(handle,&info);err!=nil{return out,err}
	reparse:=info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT!=0
	directory:=info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY!=0
	if (kind=="reparse")!=reparse || (!reparse && (kind=="directory")!=directory) ||
		(kind!="file" && kind!="directory" && kind!="reparse"){return out,fmt.Errorf("object type changed or invalid")}
	out.Attributes=info.FileAttributes
	out.VolumeSerial=info.VolumeSerialNumber
	out.FileID=uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow)
	out.LinkCount=info.NumberOfLinks
	out.CreationFiletime=adFiletime(info.CreationTime)
	out.LastAccessFiletime=adFiletime(info.LastAccessTime)
	out.LastWriteFiletime=adFiletime(info.LastWriteTime)
	out.SizeBytes=uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)
	out.SecurityDescriptorSHA256,err=adMetadataSecurityDigest(handle)
	if err!=nil{return out,err}
	out.SecurityState="owner_group_dacl_digest_observed_sacl_unobserved"
	if reparse {
		out.StreamState="reparse_streams_not_observed"
		return out,nil
	}
	out.Streams,err=adMetadataStreams(handle)
	if err!=nil{return out,err}
	out.StreamState="stream_names_and_sizes_observed"
	out.State="partial_metadata_observed"
	return out,nil
}

// GetSecurityInfo returns a local-allocated self-relative descriptor for
// the open object. Hash only the requested owner/group/DACL projection.
// https://learn.microsoft.com/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo
func adMetadataSecurityDigest(handle syscall.Handle)(string,error){
	advapi:=syscall.NewLazyDLL("advapi32.dll")
	get:=advapi.NewProc("GetSecurityInfo")
	length:=advapi.NewProc("GetSecurityDescriptorLength")
	valid:=advapi.NewProc("IsValidSecurityDescriptor")
	free:=kernel.NewProc("LocalFree")
	for _,p:=range []*syscall.LazyProc{get,length,valid,free}{if err:=p.Find();err!=nil{return "",err}}
	var sd unsafe.Pointer
	rc,_,_:=get.Call(uintptr(handle),1,7,0,0,0,0,uintptr(unsafe.Pointer(&sd))) // SE_FILE_OBJECT, OWNER|GROUP|DACL
	if sd!=nil{defer free.Call(uintptr(sd))}
	if rc!=0{return "",fmt.Errorf("GetSecurityInfo: %w",syscall.Errno(rc))}
	if sd==nil{return "",fmt.Errorf("null security descriptor")}
	ok,_,_:=valid.Call(uintptr(sd))
	if ok==0{return "",fmt.Errorf("invalid native security descriptor")}
	n,_,_:=length.Call(uintptr(sd))
	if n<20||n>adMetadataMaxBuffer{return "",fmt.Errorf("security descriptor length outside bound")}
	b:=unsafe.Slice((*byte)(sd),int(n))
	if binary.LittleEndian.Uint16(b[2:4])&0x8000==0{return "",fmt.Errorf("security descriptor is not self-relative")}
	return fmt.Sprintf("sha256:%x",sha256.Sum256(b)),nil
}

// FileStreamInfo enumerates stream metadata on the same handle; the stream
// contents are never opened. EOF means no stream entries returned.
// https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getfileinformationbyhandleex
func adMetadataStreams(handle syscall.Handle)([]ADStreamObservation,error){
	proc:=kernel.NewProc("GetFileInformationByHandleEx")
	if err:=proc.Find();err!=nil{return nil,err}
	for size:=4096;size<=adMetadataMaxBuffer;size*=2{
		// Allocate aligned storage for FILE_STREAM_INFO.
		words:=make([]uint64,size/8)
		b:=unsafe.Slice((*byte)(unsafe.Pointer(&words[0])),size)
		rc,_,e:=proc.Call(uintptr(handle),7,uintptr(unsafe.Pointer(&b[0])),uintptr(size))
		runtime.KeepAlive(words)
		if rc!=0{return decodeADStreamInfo(b)}
		if e==syscall.Errno(38){return []ADStreamObservation{},nil} // ERROR_HANDLE_EOF
		if e!=syscall.Errno(122)&&e!=syscall.Errno(234){return nil,fmt.Errorf("FileStreamInfo: %w",e)}
	}
	return nil,fmt.Errorf("stream metadata buffer limit exceeded")
}

// InspectADMetadataPreview is separate from the normal capture contract so
// the more expensive per-object inspection is explicitly requested.
func InspectADMetadataPreview()(ADMetadataPreview,error){
	p,err:=InspectADFilePreview()
	if err!=nil{return ADMetadataPreview{},err}
	out,err:=buildADMetadataPreview(p,inspectADObjectMetadata)
	if err!=nil{return ADMetadataPreview{},err}
	out.ObservedUTC=time.Now().UTC()
	return out,nil
}

func buildADMetadataPreview(p ADFilePreview,inspect func(string,string)(ADObjectMetadata,error))(ADMetadataPreview,error){
	out:=ADMetadataPreview{FilePreview:p,Objects:make([]ADObjectMetadata,0),
		State:"partial_metadata_observed",SACLState:"not_observed",CoverageState:"not_established",CaptureState:"not_performed"}
	paths:=map[string]string{}
	add:=func(path,kind string)error{
		if old,ok:=paths[path];ok&&old!=kind{return fmt.Errorf("conflicting observed object kinds")}
		paths[path]=kind
		if len(paths)>adMetadataMaxObjects{return fmt.Errorf("AD metadata object limit exceeded")}
		return nil
	}
	for _,d:=range p.Directories{if err:=add(d.Path,"directory");err!=nil{return out,err}}
	for _,f:=range p.Matches{if err:=add(f.Path,"file");err!=nil{return out,err}}
	for _,r:=range p.Junctions{if err:=add(r.Path,"reparse");err!=nil{return out,err}}
	keys:=make([]string,0,len(paths))
	for path:=range paths{keys=append(keys,path)}
	sort.Strings(keys)
	deadline:=time.Now().Add(2*time.Minute)
	streams,nameBytes:=0,0
	for _,path:=range keys{
		if time.Now().After(deadline){return out,fmt.Errorf("AD metadata observation time budget exceeded")}
		row,err:=inspect(path,paths[path])
		if err!=nil{
			row.Path,row.Kind=path,paths[path]
			row.State,row.Diagnostic="metadata_review_required",err.Error()
		}
		if row.Path!=path||row.Kind!=paths[path]{return out,fmt.Errorf("metadata observation identity mismatch")}
		streams+=len(row.Streams)
		for _,s:=range row.Streams{nameBytes+=len(s.Name)}
		if streams>adMetadataTotalStreams||nameBytes>adMetadataTotalNameBytes{return out,fmt.Errorf("aggregate stream metadata budget exceeded")}
		if row.State!="partial_metadata_observed"{out.State="metadata_review_required"}
		out.Objects=append(out.Objects,row)
	}
	if p.State!="live_file_preview_observed" || len(keys)==0{out.State="metadata_review_required"}
	return out,nil
}
