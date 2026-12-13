// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

// ADServiceObservation reports only SCM state and the required recovery role.
// It does not establish service health or export service-account credentials.
type ADServiceObservation struct {
	Name string `json:"name"`
	Role string `json:"role"`
	Required bool `json:"required"`
	State string `json:"state"`
	NativeState uint32 `json:"native_state,omitempty"`
	Diagnostic string `json:"diagnostic,omitempty"`
}

type adServiceSpec struct { name,role string; required bool }

var adServiceSpecs = []adServiceSpec{
	{"NTDS","directory_database",true},
	{"DNS","dns_server",false},
	{"DFSR","sysvol_replication",true},
	{"KDC","kerberos",true},
	{"Netlogon","domain_controller_discovery",true},
	{"ADWS","directory_management",true},
	{"W32Time","domain_time",true},
	{"CertSvc","certificate_services_separate_profile",false},
	{"DHCPServer","dhcp_separate_profile",false},
	{"IAS","network_policy_separate_profile",false},
}

func adSCMState(n uint32) (string,error) {
	switch n {
	case 1:return "stopped",nil
	case 2:return "start_pending",nil
	case 3:return "stop_pending",nil
	case 4:return "running",nil
	case 5:return "continue_pending",nil
	case 6:return "pause_pending",nil
	case 7:return "paused",nil
	default:return "",fmt.Errorf("unknown SCM state %d",n)
	}
}

// ObserveADServices uses the native SCM query interface only. Optional roles
// are inventoried but do not become authorized capture targets.
// https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex
func ObserveADServices() ([]ADServiceObservation,error) {
	dir,err:=systemDirectory()
	if err!=nil{return nil,err}
	dll:=syscall.NewLazyDLL(filepath.Join(dir,"advapi32.dll"))
	manager:=dll.NewProc("OpenSCManagerW")
	open:=dll.NewProc("OpenServiceW")
	query:=dll.NewProc("QueryServiceStatusEx")
	closeProc:=dll.NewProc("CloseServiceHandle")
	for _,p:=range []*syscall.LazyProc{manager,open,query,closeProc}{if err:=p.Find();err!=nil{return nil,err}}
	scm,_,e:=manager.Call(0,0,1) // SC_MANAGER_CONNECT
	if scm==0{return nil,fmt.Errorf("OpenSCManagerW: %w",e)}
	defer closeProc.Call(scm)
	out:=make([]ADServiceObservation,0,len(adServiceSpecs))
	for _,s:=range adServiceSpecs {
		row:=ADServiceObservation{Name:s.name,Role:s.role,Required:s.required,State:"unavailable"}
		name,err:=syscall.UTF16PtrFromString(s.name)
		if err!=nil{return nil,err}
		handle,_,e:=open.Call(scm,uintptr(unsafe.Pointer(name)),4) // SERVICE_QUERY_STATUS
		runtime.KeepAlive(name)
		if handle==0 {
			if e==syscall.Errno(1060){row.State="not_installed"}else{row.Diagnostic=e.Error()}
			out=append(out,row)
			continue
		}
		// SERVICE_STATUS_PROCESS comprises nine DWORD fields. We retain
		// only the service state, not process identity or service secrets.
		var status [9]uint32
		var needed uint32
		rc,_,e:=query.Call(handle,0,uintptr(unsafe.Pointer(&status[0])),uintptr(unsafe.Sizeof(status)),uintptr(unsafe.Pointer(&needed)))
		runtime.KeepAlive(&status)
		closed,_,ce:=closeProc.Call(handle)
		if closed==0{return nil,fmt.Errorf("CloseServiceHandle: %w",ce)}
		if rc==0{row.Diagnostic=e.Error();out=append(out,row);continue}
		if needed>uint32(unsafe.Sizeof(status)){return nil,fmt.Errorf("invalid SCM status size")}
		row.NativeState=status[1]
		row.State,err=adSCMState(status[1])
		if err!=nil{return nil,err}
		out=append(out,row)
	}
	return out,nil
}

// ADRegistryRequirement observes key access only, not registry contents.
// No security hives, credentials, private keys or arbitrary registry values
// are read or exported by this command.
type ADRegistryRequirement struct {
	Key string `json:"key"`
	Role string `json:"role"`
	State string `json:"state"`
	Diagnostic string `json:"diagnostic,omitempty"`
}

func ObserveADRegistryRequirements() ([]ADRegistryRequirement,error) {
	keys:=[]struct{key,role string}{
		{`SYSTEM\CurrentControlSet\Services\NTDS\Parameters`,"directory_configuration"},
		{`SYSTEM\CurrentControlSet\Services\DNS\Parameters`,"dns_server_configuration"},
		{`SYSTEM\CurrentControlSet\Services\DNS\Zones`,"dns_local_zone_configuration"},
		{`SYSTEM\CurrentControlSet\Services\DFSR\Parameters`,"replication_configuration"},
		{`SYSTEM\CurrentControlSet\Services\Netlogon\Parameters`,"netlogon_configuration"},
		{`SYSTEM\CurrentControlSet\Services\W32Time\Config`,"time_configuration"},
	}
	out:=make([]ADRegistryRequirement,0,len(keys))
	for _,item:=range keys {
		row:=ADRegistryRequirement{Key:item.key,Role:item.role,State:"key_access_unavailable"}
		path,err:=syscall.UTF16PtrFromString(item.key)
		if err!=nil{return nil,err}
		var handle syscall.Handle
		err=syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE,path,0,syscall.KEY_QUERY_VALUE|0x0100,&handle)
		if err==nil {
			row.State="key_access_observed_contents_not_read"
			if err:=syscall.RegCloseKey(handle);err!=nil{return nil,err}
		}else if err==syscall.ERROR_FILE_NOT_FOUND || err==syscall.ERROR_PATH_NOT_FOUND {
			row.State="key_not_observed"
		}else{row.Diagnostic=err.Error()}
		out=append(out,row)
	}
	return out,nil
}
