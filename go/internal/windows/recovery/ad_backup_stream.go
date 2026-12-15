// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"unicode/utf16"
)

// Native WIN32_STREAM_ID wire header ends at cStreamName (offset 20).
// Do not serialize sizeof(WIN32_STREAM_ID) or native alignment padding.
// https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-win32_stream_id
const (
	adBackupHeaderBytes=20
	adBackupBufferBytes=256*1024
	adBackupMaxNameBytes=65536
	adBackupMaxObjectStreams=65536
	adBackupData=1
	adBackupSecurity=3
	adBackupAlternateData=4
	adBackupReparse=8
	adBackupSparseBlock=9
)

// adBackupStreamEvidence is deliberately payload-free. The actual stream
// headers, names and bytes are passed unchanged to the future encrypted
// package writer. This evidence is not a restore manifest.
type adBackupStreamEvidence struct {
	Bytes uint64
	SHA256 string
	StreamCount int
	SecurityStreams int
	ReparseStreams int
	DataStreams int
	SparseBlocks int
	DataObjects []adCapturedDataStream
}

// Preserve bounded data stream names and exact logical lengths for
// independent comparison with FileStreamInfo on the same handle.
type adCapturedDataStream struct {
	Name string
	Bytes uint64
}

// copyADBackupStream validates framing and streams exact original bytes
// using fixed-size buffers. It neither skips invalid data nor invents a
// missing security stream. A failed sink or truncated input invalidates
// the whole object. The caller must discard/hold unpublished partial data.
// No file, plaintext spool, compression or encryption is created here.
func copyADBackupStream(src io.Reader,dst io.Writer,maxBytes uint64,kind string)(adBackupStreamEvidence,error){
	return inspectADBackupStream(src,dst,maxBytes,kind,nil)
}

// The production native reader supplies an independent security-descriptor
// check. Synthetic framing tests and the ordinary-file transport test
// do not establish SACL coverage.
func inspectADBackupStream(src io.Reader,dst io.Writer,maxBytes uint64,kind string,securityCheck func([]byte)error)(adBackupStreamEvidence,error){
	return inspectADBackupStreamWithPolicy(src,dst,maxBytes,kind,securityCheck,nil)
}

// A restore profile may reject a stream before its header or body is
// forwarded to a native sink. Capture retains its original semantics.
func inspectADBackupStreamWithPolicy(src io.Reader,dst io.Writer,maxBytes uint64,kind string,securityCheck func([]byte)error,policy func(uint32,[]byte)error)(adBackupStreamEvidence,error){
	var out adBackupStreamEvidence
	if src==nil||dst==nil||maxBytes<adBackupHeaderBytes||maxBytes>1<<63-1||
		(kind!="file"&&kind!="directory"&&kind!="reparse"){
		return out,fmt.Errorf("invalid backup stream inputs")
	}
	hash:=sha256.New()
	sink:=io.MultiWriter(dst,hash)
	header:=make([]byte,adBackupHeaderBytes)
	name:=make([]byte,adBackupMaxNameBytes)
	buffer:=make([]byte,adBackupBufferBytes)
	defer clear(buffer)
	dataNameBytes:=0
	for{
		n,err:=io.ReadFull(src,header)
		if err==io.EOF&&n==0{break}
		if err!=nil{return out,fmt.Errorf("incomplete backup stream header: %w",err)}
		if out.StreamCount>=adBackupMaxObjectStreams{return out,fmt.Errorf("backup stream count limit exceeded")}
		id:=binary.LittleEndian.Uint32(header[:4])
		size:=binary.LittleEndian.Uint64(header[8:16])
		nameSize:=binary.LittleEndian.Uint32(header[16:20])
		// Preserve documented stream types including hard links, EA, object
		// IDs, sparse blocks and TxFS. Other types require explicit review.
		if id<1||id>10||size>1<<63-1||nameSize>adBackupMaxNameBytes||nameSize%2!=0{
			return out,fmt.Errorf("unsupported or malformed backup stream framing")
		}
		prefix:=uint64(adBackupHeaderBytes)+uint64(nameSize)
		remaining:=maxBytes-out.Bytes
		if prefix>remaining||size>remaining-prefix{return out,fmt.Errorf("backup object byte budget exceeded")}
		if _,err:=io.ReadFull(src,name[:nameSize]);err!=nil{return out,fmt.Errorf("incomplete backup stream name: %w",err)}
		if err:=validateADBackupStreamName(name[:nameSize]);err!=nil{return out,err}
		if policy!=nil{if err:=policy(id,name[:nameSize]);err!=nil{return out,err}}
		if id==adBackupData||id==adBackupAlternateData{
			if len(out.DataObjects)>=4096||dataNameBytes+int(nameSize)>1<<20{return out,fmt.Errorf("data stream metadata budget exceeded")}
			dataNameBytes+=int(nameSize)
			streamName:="::$DATA"
			if id==adBackupData&&nameSize!=0{return out,fmt.Errorf("unexpected unnamed data stream name")}
			if id==adBackupAlternateData{
				u:=make([]uint16,int(nameSize)/2)
				for i:=range u{u[i]=binary.LittleEndian.Uint16(name[2*i:])}
				streamName=string(utf16.Decode(u))
			}
			out.DataObjects=append(out.DataObjects,adCapturedDataStream{streamName,size})
		}
		if id==adBackupSecurity&&(size<20||size>1<<20||out.SecurityStreams!=0){
			return out,fmt.Errorf("invalid or repeated backup security stream")
		}
		if id==adBackupReparse&&(size<8||size>16384||out.ReparseStreams!=0){
			return out,fmt.Errorf("invalid or repeated backup reparse stream")
		}
		if _,err:=sink.Write(header);err!=nil{return out,err}
		if _,err:=sink.Write(name[:nameSize]);err!=nil{return out,err}
		if id==adBackupSecurity&&securityCheck!=nil{
			body:=make([]byte,int(size))
			err:=func()error{
				defer clear(body)
				if _,err:=io.ReadFull(src,body);err!=nil{return err}
				if err:=securityCheck(body);err!=nil{return err}
				return adEnvelopeWrite(sink,body)
			}()
			if err!=nil{return out,err}
		}else{
			limited:=&io.LimitedReader{R:src,N:int64(size)}
			written,err:=io.CopyBuffer(sink,limited,buffer)
			if err!=nil{return out,err}
			if uint64(written)!=size||limited.N!=0{return out,fmt.Errorf("incomplete backup stream body")}
		}
		out.Bytes+=prefix+size
		out.StreamCount++
		switch id{
		case adBackupSecurity:out.SecurityStreams++
		case adBackupReparse:out.ReparseStreams++
		case adBackupData:out.DataStreams++
		case adBackupSparseBlock:out.SparseBlocks++
		}
	}
	if out.SecurityStreams!=1{return out,fmt.Errorf("required security stream absent")}
	if (kind=="reparse")!=(out.ReparseStreams==1){return out,fmt.Errorf("backup reparse stream does not match object kind")}
	out.SHA256=fmt.Sprintf("sha256:%x",hash.Sum(nil))
	return out,nil
}

func validateADBackupStreamName(b []byte)error{
	for i:=0;i<len(b);i+=2{
		u:=binary.LittleEndian.Uint16(b[i:])
		if u==0{return fmt.Errorf("embedded NUL in backup stream name")}
		switch{
		case u>=0xd800&&u<=0xdbff:
			if i+2>=len(b){return fmt.Errorf("incomplete backup stream surrogate")}
			next:=binary.LittleEndian.Uint16(b[i+2:])
			if next<0xdc00||next>0xdfff{return fmt.Errorf("invalid backup stream surrogate")}
			i+=2
		case u>=0xdc00&&u<=0xdfff:
			return fmt.Errorf("invalid backup stream surrogate")
		}
	}
	return nil
}
