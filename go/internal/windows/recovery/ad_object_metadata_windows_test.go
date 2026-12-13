// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
)

func TestADMetadataStreamDecode(t *testing.T){
	units:=utf16.Encode([]rune(":test:$DATA"))
	b:=make([]byte,24+2*len(units))
	binary.LittleEndian.PutUint32(b[4:8],uint32(len(units)*2))
	binary.LittleEndian.PutUint64(b[8:16],42)
	for i,u:=range units{binary.LittleEndian.PutUint16(b[24+2*i:],u)}
	rows,err:=decodeADStreamInfo(b)
	if err!=nil||len(rows)!=1||rows[0].Name!=":test:$DATA"||rows[0].SizeBytes!=42{t.Fatalf("stream decode %+v %v",rows,err)}
	binary.LittleEndian.PutUint32(b[:4],8)
	if _,err:=decodeADStreamInfo(b);err==nil{t.Fatal("overlapping stream record accepted")}
	binary.LittleEndian.PutUint32(b[:4],0)
	binary.LittleEndian.PutUint32(b[4:8],65536)
	if _,err:=decodeADStreamInfo(b);err==nil{t.Fatal("out of bounds stream accepted")}
}

func TestADMetadataDedupAndEmptyDirectory(t *testing.T){
	p:=ADFilePreview{State:"live_file_preview_observed",
		Directories:[]ADPreviewDirectory{{Path:"root"},{Path:"empty"},{Path:"root"}},
		Matches:[]ADPreviewMatch{{Path:"file"},{Path:"file"}},
	}
	calls:=0
	out,err:=buildADMetadataPreview(p,func(path,kind string)(ADObjectMetadata,error){
		calls++
		row:=ADObjectMetadata{Path:path,Kind:kind,State:"partial_metadata_observed"}
		if path=="file"{return row,errors.New("access denied")}
		return row,nil
	})
	if err!=nil||calls!=3||len(out.Objects)!=3||out.Objects[0].Path!="empty"||
		out.State!="metadata_review_required"||out.CoverageState!="not_established"||out.SACLState!="not_observed"{
		t.Fatalf("metadata %+v %v",out,err)
	}
}

func TestADMetadataNativeTemporaryFile(t *testing.T){
	dir:=t.TempDir()
	file:=filepath.Join(dir,"metadata.txt")
	if err:=os.WriteFile(file,[]byte("main"),0600);err!=nil{t.Fatal(err)}
	if err:=os.WriteFile(file+":guidon-test",[]byte("stream"),0600);err!=nil{t.Fatal(err)}
	final,_,err:=resolveSource(file)
	if err!=nil{t.Fatal(err)}
	row,err:=inspectADObjectMetadata(final,"file")
	if err!=nil||row.SizeBytes!=4||row.SecurityDescriptorSHA256==""||row.LinkCount==0{
		t.Fatalf("native metadata %+v %v",row,err)
	}
	found:=false
	for _,s:=range row.Streams{if s.Name==":guidon-test:$DATA"&&s.SizeBytes==6{found=true}}
	if !found{t.Fatalf("named stream not observed %+v",row.Streams)}
	empty:=filepath.Join(dir,"empty")
	if err:=os.Mkdir(empty,0700);err!=nil{t.Fatal(err)}
	final,_,err=resolveSource(empty)
	if err!=nil{t.Fatal(err)}
	row,err=inspectADObjectMetadata(final,"directory")
	if err!=nil||row.SecurityDescriptorSHA256==""{t.Fatalf("directory metadata %+v %v",row,err)}
}
