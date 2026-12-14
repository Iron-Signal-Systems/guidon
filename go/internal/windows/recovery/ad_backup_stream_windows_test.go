// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"io"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Exercise BackupRead transport with ordinary temporary data under the CI
// identity. This intentionally does not claim SACL or gMSA privilege tests.
func TestADNativeBackupReadTemporaryFile(t *testing.T){
	path:=filepath.Join(t.TempDir(),"data.txt")
	if err:=os.WriteFile(path,[]byte("ordinary data"),0600);err!=nil{t.Fatal(err)}
	if err:=os.WriteFile(path+":guidon-test",[]byte("alternate data"),0600);err!=nil{t.Fatal(err)}
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil{t.Fatal(err)}
	handle,err:=syscall.CreateFile(p,0x80000000|0x20000,syscall.FILE_SHARE_READ,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS,0)
	if err!=nil{t.Fatal(err)}
	defer syscall.CloseHandle(handle)
	expected,err:=adMetadataStreams(handle)
	if err!=nil{t.Fatal(err)}
	r,err:=newADNativeBackupReader(handle)
	if err!=nil{t.Fatal(err)}
	out,readErr:=copyADBackupStream(r,io.Discard,1<<20,"file")
	closeErr:=r.close()
	if readErr!=nil||closeErr!=nil||out.SecurityStreams!=1||out.DataStreams==0||out.StreamCount<3{
		t.Fatalf("native BackupRead %+v %v %v",out,readErr,closeErr)
	}
	if err:=matchADCapturedDataStreams("file",uint64(len("ordinary data")),expected,out);err!=nil{t.Fatalf("native stream comparison %+v %+v: %v",expected,out.DataObjects,err)}
}

// Explicit native lab acceptance, not a default CI privilege requirement.
// Only newly created synthetic fixtures are read. This exercises the
// production leaf reader, including the complete independent descriptor
// check and existing backup/security token, without VSS or AD data.
func TestADNativeProtectedBackupFixtures(t *testing.T){
	if os.Getenv("GUIDON_AD_NATIVE_FIXTURES")!="1"{t.Skip("explicit native fixture test required")}
	dir:=t.TempDir()
	file:=filepath.Join(dir,"ordinary.txt")
	empty:=filepath.Join(dir,"empty.txt")
	child:=filepath.Join(dir,"child")
	if err:=os.WriteFile(file,[]byte("synthetic ordinary data"),0600);err!=nil{t.Fatal(err)}
	if err:=os.WriteFile(file+":guidon-test",[]byte("synthetic alternate data"),0600);err!=nil{t.Fatal(err)}
	if err:=os.WriteFile(empty,nil,0600);err!=nil{t.Fatal(err)}
	if err:=os.Mkdir(child,0700);err!=nil{t.Fatal(err)}
	if err:=os.WriteFile(child+":guidon-test",[]byte("synthetic directory stream"),0600);err!=nil{t.Fatal(err)}
	for _,f:=range []struct{name,path,kind string}{
		{"ordinary_with_ads",file,"file"},
		{"empty_file",empty,"file"},
		{"directory_with_ads",child,"directory"},
		{"ordinary_directory",dir,"directory"},
	}{
		t.Run(f.name,func(t *testing.T){
			var evidence adCapturedObjectEvidence
			err:=withADReadToken(func()error{
				var err error
				evidence,err=captureADBackupObjectAtPath(f.path,f.path,f.kind,io.Discard,1<<20)
				return err
			})
			if err!=nil{t.Fatal(fmt.Errorf("synthetic fixture capture: %w",err))}
			if evidence.State!="backup_stream_written_coverage_unverified"||evidence.Streams.SecurityStreams!=1{
				t.Fatal("native fixture evidence incomplete")
			}
			t.Logf("FIXTURE_PASS kind=%s streams=%d security=%d bytes=%d",f.kind,evidence.Streams.StreamCount,evidence.Streams.SecurityStreams,evidence.Streams.Bytes)
		})
	}
}
