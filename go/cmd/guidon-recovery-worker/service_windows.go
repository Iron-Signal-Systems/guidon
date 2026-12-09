// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"fmt"
	"syscall"
	"unsafe"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/recovery"
)

const probeServiceName = "GuidonRecoveryWorkerProbe"

type serviceTableEntry struct { Name *uint16; Main uintptr }
type serviceStatus struct {
	ServiceType,CurrentState,ControlsAccepted,Win32ExitCode,ServiceSpecificExitCode,CheckPoint,WaitHint uint32
}

var (
	serviceAPI = syscall.NewLazyDLL("advapi32.dll")
	probeSID string
	probeMainCallback = syscall.NewCallback(probeMain)
	probeControlCallback = syscall.NewCallback(probeControl)
)

func probeControl(control,eventType,eventData,context uintptr) uintptr { return 120 }

func setProbeStatus(handle uintptr,state,code uint32) error {
	s := serviceStatus{ServiceType:0x10,CurrentState:state}
	if state == 2 { s.CheckPoint=1; s.WaitHint=60000 }
	if code != 0 { s.Win32ExitCode=1066; s.ServiceSpecificExitCode=code }
	rc,_,e := serviceAPI.NewProc("SetServiceStatus").Call(handle,uintptr(unsafe.Pointer(&s)))
	if rc == 0 { return e }
	return nil
}

func probeMain(argc,argv uintptr) uintptr {
	name,_ := syscall.UTF16PtrFromString(probeServiceName)
	handle,_,_ := serviceAPI.NewProc("RegisterServiceCtrlHandlerExW").Call(uintptr(unsafe.Pointer(name)),probeControlCallback,0)
	if handle == 0 { return 0 }
	if err := setProbeStatus(handle,2,0); err != nil { return 0 }
	if err := setProbeStatus(handle,4,0); err != nil { _=setProbeStatus(handle,1,2); return 0 }
	_,err := recovery.ObserveWorkerIdentity(probeSID)
	code := uint32(0)
	if err != nil { code=1; reportProbeFailure(err) }
	_ = setProbeStatus(handle,1,code)
	return 0
}

func reportProbeFailure(err error) {
	name,_ := syscall.UTF16PtrFromString(probeServiceName)
	h,_,_ := serviceAPI.NewProc("RegisterEventSourceW").Call(0,uintptr(unsafe.Pointer(name)))
	if h == 0 { return }
	defer serviceAPI.NewProc("DeregisterEventSource").Call(h)
	msg,e := syscall.UTF16PtrFromString(err.Error())
	if e != nil { return }
	values := [1]*uint16{msg}
	serviceAPI.NewProc("ReportEventW").Call(h,1,0,1,0,1,0,uintptr(unsafe.Pointer(&values[0])),0)
}

func runProbeService(expectedSID string) error {
	for _,n := range []string{"StartServiceCtrlDispatcherW","RegisterServiceCtrlHandlerExW","SetServiceStatus","RegisterEventSourceW","DeregisterEventSource","ReportEventW"} {
		if err := serviceAPI.NewProc(n).Find(); err != nil { return err }
	}
	probeSID=expectedSID
	name,err := syscall.UTF16PtrFromString(probeServiceName)
	if err != nil { return err }
	table := [2]serviceTableEntry{{Name:name,Main:probeMainCallback},{}}
	rc,_,e := serviceAPI.NewProc("StartServiceCtrlDispatcherW").Call(uintptr(unsafe.Pointer(&table[0])))
	if rc == 0 { return fmt.Errorf("StartServiceCtrlDispatcherW: %w",e) }
	return nil
}
