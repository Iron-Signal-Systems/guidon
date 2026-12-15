// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"strings"
	"io"
	"testing"
	"unsafe"
)

// This initial restore-side acceptance is intentionally test-only. It
// handles bounded synthetic objects in a newly created temporary directory.
// No production restore command, AD package reader, live destination,
// account-right assignment or service configuration is exposed.
//
// The existing disposable read thread enables backup/security rights.
// For this test only, enable the already assigned restore right on that
// same temporary impersonation token. The primary token is not changed.
func enableADFixtureRestorePrivilege() error {
	var token syscall.Token
	open := registryAPI.NewProc("OpenThreadToken")
	rc, _, e := open.Call(^uintptr(1), syscall.TOKEN_QUERY|syscall.TOKEN_ADJUST_PRIVILEGES, 1, uintptr(unsafe.Pointer(&token)))
	if rc == 0 {
		return fmt.Errorf("open fixture restore token: %w", e)
	}
	defer token.Close()
	name, err := syscall.UTF16PtrFromString("SeRestorePrivilege")
	if err != nil {
		return err
	}
	var p struct {
		Count uint32
		Entry tokenPrivilege
	}
	p.Count = 1
	rc, _, e = registryAPI.NewProc("LookupPrivilegeValueW").Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&p.Entry)))
	if rc == 0 {
		return fmt.Errorf("lookup existing restore privilege: %w", e)
	}
	p.Entry.Attributes = 2 // SE_PRIVILEGE_ENABLED
	rc, _, e = registryAPI.NewProc("AdjustTokenPrivileges").Call(uintptr(token), 0, uintptr(unsafe.Pointer(&p)), 0, 0, 0)
	if rc == 0 || e != syscall.Errno(0) {
		return fmt.Errorf("enable existing fixture restore privilege: %w", e)
	}
	return nil
}

func readADFixtureDescriptor(path string) (out []byte, err error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, 0x80000000|0x20000|0x01000000, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000, 0)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, syscall.CloseHandle(h)) }()
	return readADFullSecurityDescriptor(h)
}

func TestADNativeRestoreSyntheticFixtures(t *testing.T) {
	if os.Getenv("GUIDON_AD_NATIVE_RESTORE_FIXTURES") != "1" {
		t.Skip("explicit elevated native restore fixture acceptance required")
	}
	root := t.TempDir()
	for _, fixture := range []struct {
		name, kind, body, ads string
	}{
		{"file_with_ads", "file", "Guidon synthetic file data", "synthetic alternate data"},
		{"empty_file", "file", "", ""},
		{"directory_with_ads", "directory", "", "synthetic directory alternate data"},
		{"empty_directory", "directory", "", ""},
		{"multi_buffer_file_and_ads", "file", strings.Repeat("0123456789abcdef",131073), strings.Repeat("alternate",40001)},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			src := filepath.Join(root, fixture.name+"-source")
			dst := filepath.Join(root, fixture.name+"-restored")
			if fixture.kind == "directory" {
				if err := os.Mkdir(src, 0700); err != nil { t.Fatal(err) }
			} else {
				if err := os.WriteFile(src, []byte(fixture.body), 0600); err != nil { t.Fatal(err) }
			}
			if fixture.ads != "" {
				if err := os.WriteFile(src+":guidon-test", []byte(fixture.ads), 0600); err != nil { t.Fatal(err) }
			}
			var raw bytes.Buffer
			defer func() { clear(raw.Bytes()) }()
			var source, restored adCapturedObjectEvidence
			var nativeCalls int
			err := withADReadToken(func() error {
				if err := enableADFixtureRestorePrivilege(); err != nil { return err }
				var err error
				source, err = captureADBackupObjectAtPath(src, src, fixture.kind, &raw, 8<<20)
				if err != nil { return err }
				sourceSD, err := readADFixtureDescriptor(src)
				if err != nil { return err }
				defer clear(sourceSD)

				// A new empty object is required. Never overwrite a file.
				disposition := uint32(syscall.CREATE_NEW)
				if fixture.kind == "directory" {
					if err := os.Mkdir(dst, 0700); err != nil { return err }
					disposition = syscall.OPEN_EXISTING
				}
				p, err := syscall.UTF16PtrFromString(dst)
				if err != nil { return err }
				// GENERIC_WRITE | WRITE_OWNER | WRITE_DAC | ACCESS_SYSTEM_SECURITY.
				h, err := syscall.CreateFile(p, 0x40000000|0x80000|0x40000|0x01000000, 0, nil, disposition, syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000, 0)
				if err != nil { return err }
				nativeCalls, err = restoreADOrdinaryBackupStream(h, bytes.NewReader(raw.Bytes()), source.Streams.Bytes, source.Streams.SHA256, fixture.kind)
				writeErr := err
				if err := errors.Join(writeErr, syscall.CloseHandle(h)); err != nil { return err }

				// Read back security and stream accounting independently.
				restoredSD, err := readADFixtureDescriptor(dst)
				if err != nil { return err }
				defer clear(restoredSD)
				if !bytes.Equal(sourceSD, restoredSD) {
					return fmt.Errorf("fixture full security descriptor differs after restore")
				}
				restored, err = captureADBackupObjectAtPath(dst, dst, fixture.kind, io.Discard, 8<<20)
				if err != nil { return err }
				if restored.Streams.SecurityStreams != 1 || restored.SizeBytes != source.SizeBytes ||
					restored.Streams.StreamCount != source.Streams.StreamCount {
					return fmt.Errorf("restored object stream accounting mismatch")
				}
				return nil
			})
			if err != nil { t.Fatal(err) }
			if fixture.kind == "file" {
				body, err := os.ReadFile(dst)
				if err != nil || string(body) != fixture.body { t.Fatal("restored primary data mismatch", err) }
			}
			if fixture.ads != "" {
				body, err := os.ReadFile(dst+":guidon-test")
				if err != nil || string(body) != fixture.ads { t.Fatal("restored alternate data mismatch", err) }
			}
			if fixture.name=="multi_buffer_file_and_ads" && nativeCalls<2 {t.Fatal("large fixture did not exercise multiple native writes")}
			t.Logf("RESTORE_FIXTURE_PASS kind=%s streams=%d security=%d bytes=%d native_calls=%d", fixture.kind, restored.Streams.StreamCount, restored.Streams.SecurityStreams, source.Streams.Bytes,nativeCalls)
		})
	}
}

// Exercise the native chunk layout independently of the Windows provider.
// The sink consumes arbitrary fragmented input without padding or losing
// bytes, including every small tail size around the native buffer boundary.
func TestADRestoreChunkBoundaries(t *testing.T){
 for tail:=0;tail<=64;tail++{
  raw:=bytes.Repeat([]byte{byte(tail+1)},adBackupBufferBytes+tail)
  var received bytes.Buffer
  w,err:=newADRestoreChunkWriter(uint64(len(raw)),func(p []byte)error{
   if len(p)<adRestoreMinChunk||len(p)>adBackupBufferBytes{return fmt.Errorf("native chunk size out of bounds")}
   _,err:=received.Write(p);return err
  })
  if err!=nil{t.Fatal(err)}
  for off:=0;off<len(raw);{
   end:=off+997;if end>len(raw){end=len(raw)}
   n,err:=w.Write(raw[off:end]);if err!=nil||n!=end-off{t.Fatalf("fragment write: %d %v",n,err)}
   off=end
  }
  if err:=w.finish();err!=nil||!bytes.Equal(raw,received.Bytes()){t.Fatalf("tail %d mismatch: %v",tail,err)}
 }
 w,err:=newADRestoreChunkWriter(64,func([]byte)error{return errors.New("injected native write failure")})
 if err!=nil{t.Fatal(err)}
 if _,err:=w.Write(make([]byte,64));err==nil{t.Fatal("native failure ignored")}
 if err:=w.finish();err==nil{t.Fatal("failed writer accepted")}
 if _,err:=w.Write([]byte{1});err==nil{t.Fatal("poisoned writer reused")}
 w,err=newADRestoreChunkWriter(64,func([]byte)error{return nil})
 if err!=nil{t.Fatal(err)}
 if _,err:=w.Write(make([]byte,63));err!=nil{t.Fatal(err)}
 if err:=w.finish();err==nil{t.Fatal("incomplete object accepted")}
}

func TestADOrdinaryRestoreStreamPolicy(t *testing.T){
 if err:=adOrdinaryRestoreStreamPolicy(adBackupData,nil);err!=nil{t.Fatal(err)}
 if err:=adOrdinaryRestoreStreamPolicy(adBackupSecurity,nil);err!=nil{t.Fatal(err)}
 if err:=adOrdinaryRestoreStreamPolicy(adBackupReparse,nil);err==nil{t.Fatal("reparse stream accepted")}
 if err:=adOrdinaryRestoreStreamPolicy(5,nil);err==nil{t.Fatal("hard link stream accepted")}
 for _,name:=range []string{":safe:$DATA",":..\\bad:$DATA",":bad:extra:$DATA",":bad:$INDEX_ALLOCATION"}{
  raw:=make([]byte,0,len(name)*2)
  for _,r:=range name{raw=append(raw,byte(r),byte(r>>8))}
  err:=adOrdinaryRestoreStreamPolicy(adBackupAlternateData,raw)
  if (err==nil)!=(name==":safe:$DATA"){t.Fatalf("unexpected stream policy result %q: %v",name,err)}
 }
}
