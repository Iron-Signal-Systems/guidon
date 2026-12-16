// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// sourceMetadataOpenError retains the exact CreateFileW failure stage. A
// later final-path lookup failure is not evidence of a missing live root.
// Preserve the original diagnostic and errors.Is behavior for existing callers.
type sourceMetadataOpenError struct {
	path string
	err  error
}

func (e *sourceMetadataOpenError) Error() string {
	return fmt.Sprintf("open source metadata %s: %v", e.path, e.err)
}

func (e *sourceMetadataOpenError) Unwrap() error {
	return e.err
}

// resolveSource opens the actual object without FILE_FLAG_OPEN_REPARSE_POINT,
// following mount points and junctions. It reads no file content.
func resolveSource(path string) (string,string,error) {
	final,g,err:=resolveSourceMetadata(path,0)
	if !errors.Is(err,syscall.ERROR_ACCESS_DENIED) {return final,g,err}
	// Retry only a denied metadata observation with the existing backup
	// privilege enabled on a temporary thread token. No file content is read.
	return withBackupMetadataToken(func()(string,string,error){return resolveSourceMetadata(path,0x80)})
}

func resolveSourceMetadata(path string,access uint32) (string,string,error) {
	// Ordinary absolute DOS paths and local volume GUID paths are supported.
	if !filepath.IsAbs(path) {return "","",fmt.Errorf("source path is not absolute")}
	if strings.HasPrefix(path,`\\`) {
		if _,err:=guidRoot(path);err!=nil {return "","",err}
	}
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil {return "","",err}
	handle,err:=syscall.CreateFile(p,access,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS,0)
	if err!=nil {return "","",&sourceMetadataOpenError{path: path, err: err}}
	defer syscall.CloseHandle(handle)
	proc:=kernel.NewProc("GetFinalPathNameByHandleW")
	if err:=proc.Find();err!=nil {return "","",err}
	buf:=make([]uint16,32768)
	// VOLUME_NAME_GUID | FILE_NAME_NORMALIZED.
	n,_,e:=proc.Call(uintptr(handle),uintptr(unsafe.Pointer(&buf[0])),uintptr(len(buf)),1)
	runtime.KeepAlive(buf)
	if n==0 {return "","",fmt.Errorf("GetFinalPathNameByHandleW %s: %w",path,e)}
	if n>=uintptr(len(buf)) || buf[n]!=0 {return "","",fmt.Errorf("invalid returned final path")}
	final:=syscall.UTF16ToString(buf[:n])
	g,err:=guidRoot(final)
	if err!=nil {return "","",err}
	return final,g,nil
}

func expandSourcePath(path string) (string,error) {
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil {return "",err}
	proc:=kernel.NewProc("ExpandEnvironmentStringsW")
	if err:=proc.Find();err!=nil {return "",err}
	buf:=make([]uint16,32768)
	n,_,e:=proc.Call(uintptr(unsafe.Pointer(p)),uintptr(unsafe.Pointer(&buf[0])),uintptr(len(buf)))
	runtime.KeepAlive(p)
	runtime.KeepAlive(buf)
	if n==0 {return "",fmt.Errorf("ExpandEnvironmentStringsW: %w",e)}
	if n>uintptr(len(buf)) || buf[n-1]!=0 {return "",fmt.Errorf("invalid expanded path")}
	out:=syscall.UTF16ToString(buf[:n-1])
	if strings.Contains(out,"%") {return "",fmt.Errorf("unresolved environment variable")}
	return out,nil
}
