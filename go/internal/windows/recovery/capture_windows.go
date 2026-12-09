// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type nativeCaptureResult struct {
	StartedUTC time.Time
	FinishedUTC time.Time
	ExitCode int
	State string
}

// runNativeCapture is intentionally unreachable from the CLI/service probe.
// Critical volume validation, exclusive custody and authorization must be
// established before wiring it into the worker.
func runNativeCapture(drive,expectedVolume string,minimum uint64,output io.Writer) (nativeCaptureResult,error) {
	r := nativeCaptureResult{ExitCode:-1,State:"not_started"}
	if output == nil || expectedVolume == "" { return r,fmt.Errorf("volume binding and output sink required") }
	p,err := InspectDestination(drive,minimum)
	if err != nil { return r,err }
	if !strings.EqualFold(p.Destination.VolumeGUID,expectedVolume) { return r,fmt.Errorf("destination identity changed") }
	args,err := captureArgs(drive)
	if err != nil { return r,err }
	// wbadmin supports volume GUID paths as destinations. Use the freshly observed
	// volume identity, not a mutable drive letter.
	args[2]="-backupTarget:"+p.Destination.VolumeGUID
	include,err:=explicitSourceArgument(p.Destination.VolumeGUID,p.ObservedSources)
	if err!=nil {return r,err}
	args=append(args,include)
	dir,err := backupSystemDirectory()
	if err != nil { return r,err }
	cmd := exec.Command(filepath.Join(dir,"wbadmin.exe"),args...)
	cmd.Dir = dir
	cmd.Stdout = output
	cmd.Stderr = output
	r.StartedUTC = time.Now().UTC()
	if err := cmd.Start(); err != nil { return r,fmt.Errorf("start native backup: %w",err) }
	r.State = "native_process_started"
	err = cmd.Wait()
	r.FinishedUTC = time.Now().UTC()
	r.ExitCode = cmd.ProcessState.ExitCode()
	if err != nil { r.State = "native_process_failed_or_interrupted"; return r,fmt.Errorf("native backup process: %w",err) }
	r.State = "native_process_exit_zero_catalog_unverified"
	return r,nil
}

func backupSystemDirectory() (string,error) {
	buf := make([]uint16,32768)
	proc := kernel.NewProc("GetSystemDirectoryW")
	if err := proc.Find(); err != nil { return "",err }
	n,_,e := proc.Call(uintptr(unsafe.Pointer(&buf[0])),uintptr(len(buf)))
	runtime.KeepAlive(buf)
	if n == 0 { return "",fmt.Errorf("GetSystemDirectoryW: %w",e) }
	if n >= uintptr(len(buf)) || buf[n] != 0 { return "",fmt.Errorf("invalid system directory") }
	dir := syscall.UTF16ToString(buf[:n])
	if !filepath.IsAbs(dir) { return "",fmt.Errorf("system directory not absolute") }
	return dir,nil
}
