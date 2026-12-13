// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func adTestBackupStream(id uint32,name,body []byte)[]byte{
	b:=make([]byte,adBackupHeaderBytes)
	binary.LittleEndian.PutUint32(b[:4],id)
	binary.LittleEndian.PutUint64(b[8:16],uint64(len(body)))
	binary.LittleEndian.PutUint32(b[16:20],uint32(len(name)))
	b=append(b,name...)
	return append(b,body...)
}

func TestADBackupStreamExactBytes(t *testing.T){
	raw:=adTestBackupStream(adBackupSecurity,nil,make([]byte,20))
	raw=append(raw,adTestBackupStream(adBackupData,nil,bytes.Repeat([]byte{0xa5},adBackupBufferBytes+11))...)
	raw=append(raw,adTestBackupStream(4,[]byte{':',0,'x',0},[]byte("alternate"))...)
	var sink bytes.Buffer
	out,err:=copyADBackupStream(bytes.NewReader(raw),&sink,uint64(len(raw)),"file")
	if err!=nil||!bytes.Equal(raw,sink.Bytes())||out.SHA256!=digest(raw)||out.Bytes!=uint64(len(raw))||
		out.StreamCount!=3||out.SecurityStreams!=1||out.DataStreams!=1{
		t.Fatalf("backup stream verification %+v %v",out,err)
	}
}

func TestADBackupStreamRefusals(t *testing.T){
	security:=adTestBackupStream(adBackupSecurity,nil,make([]byte,20))
	data:=adTestBackupStream(adBackupData,nil,[]byte("data"))
	raw:=append(append([]byte{},security...),data...)
	for _,tc:=range []struct{name string;data []byte;limit uint64;kind string}{
		{"truncated",raw[:len(raw)-1],1000,"file"},
		{"missing security",data,1000,"file"},
		{"budget",raw,uint64(len(raw)-1),"file"},
		{"unexpected link",raw,1000,"reparse"},
		{"unknown stream",append(append([]byte{},security...),adTestBackupStream(99,nil,nil)...),1000,"file"},
		{"malformed name",append(append([]byte{},security...),adTestBackupStream(4,[]byte{1},nil)...),1000,"file"},
		{"duplicate security",append(append([]byte{},security...),security...),1000,"file"},
	}{
		t.Run(tc.name,func(t *testing.T){
			if out,err:=copyADBackupStream(bytes.NewReader(tc.data),io.Discard,tc.limit,tc.kind);err==nil||out.SHA256!=""{
				t.Fatalf("invalid backup stream accepted %+v %v",out,err)
			}
		})
	}
}

type adFailingBackupSink struct{}
func (adFailingBackupSink)Write([]byte)(int,error){return 0,errors.New("injected sink failure")}

func TestADBackupStreamSinkFailure(t *testing.T){
	raw:=adTestBackupStream(adBackupSecurity,nil,make([]byte,20))
	if out,err:=copyADBackupStream(bytes.NewReader(raw),adFailingBackupSink{},1000,"directory");err==nil||out.SHA256!=""{
		t.Fatal("failed write reported success")
	}
}

func TestADBackupSecurityIndependentComparison(t *testing.T){
	expected:=bytes.Repeat([]byte{0x41},32)
	raw:=adTestBackupStream(adBackupSecurity,nil,expected)
	var dst bytes.Buffer
	check:=func(b []byte)error{
		if !bytes.Equal(b,expected){return errors.New("descriptor mismatch")}
		return nil
	}
	out,err:=inspectADBackupStream(bytes.NewReader(raw),&dst,1024,"directory",check)
	if err!=nil||out.SecurityStreams!=1||!bytes.Equal(dst.Bytes(),raw){t.Fatalf("security comparison %+v %v",out,err)}
	raw[len(raw)-1]^=1
	if out,err:=inspectADBackupStream(bytes.NewReader(raw),io.Discard,1024,"directory",check);err==nil||out.SHA256!=""{t.Fatal("mismatched security descriptor accepted")}
}
