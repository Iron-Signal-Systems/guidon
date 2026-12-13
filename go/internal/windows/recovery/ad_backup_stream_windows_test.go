// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"io"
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
