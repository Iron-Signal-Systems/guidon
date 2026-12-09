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

type shareInfo2 struct {
	netname *uint16
	kind uint32
	remark *uint16
	permissions,maxUses,currentUses uint32
	path,password *uint16
}

// localShare reads the native local share definition. The password member
// is never inspected. No files are opened through the share.
func localShare(name string) (Share,error) {
	var s Share
	dir,err:=systemDirectory()
	if err!=nil {return s,err}
	dll:=syscall.NewLazyDLL(filepath.Join(dir,"netapi32.dll"))
	get:=dll.NewProc("NetShareGetInfo")
	free:=dll.NewProc("NetApiBufferFree")
	size:=dll.NewProc("NetApiBufferSize")
	for _,p:=range []*syscall.LazyProc{get,free,size} {
		if err:=p.Find();err!=nil {return s,err}
	}
	n,err:=syscall.UTF16PtrFromString(name)
	if err!=nil {return s,err}
	var info *shareInfo2
	rc,_,_:=get.Call(0,uintptr(unsafe.Pointer(n)),2,uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(n)
	if rc!=0 {return s,fmt.Errorf("NetShareGetInfo %s: %w",name,syscall.Errno(rc))}
	if info==nil {return s,fmt.Errorf("null native share info")}
	defer free.Call(uintptr(unsafe.Pointer(info)))
	var bytes uint32
	rc,_,_=size.Call(uintptr(unsafe.Pointer(info)),uintptr(unsafe.Pointer(&bytes)))
	if rc!=0 {return s,fmt.Errorf("NetApiBufferSize: %w",syscall.Errno(rc))}
	if uint64(bytes)<uint64(unsafe.Sizeof(*info)) || bytes>1<<20 {return s,fmt.Errorf("invalid share buffer length")}
	if info.kind&0xff!=0 {return s,fmt.Errorf("share %s is not a disk share",name)}
	path,err:=shareBufferString(unsafe.Pointer(info),bytes,info.path)
	if err!=nil {return s,err}
	if !filepath.IsAbs(path) {return s,fmt.Errorf("share %s path is not absolute",name)}
	return Share{Name:name,Path:path},nil
}

// shareBufferString bounds the scan to the allocation reported by NetAPI.
func shareBufferString(base unsafe.Pointer,length uint32,p *uint16) (string,error) {
	if base==nil || p==nil {return "",fmt.Errorf("null share buffer string")}
	start,addr:=uintptr(base),uintptr(unsafe.Pointer(p))
	if addr<start || addr-start>=uintptr(length) || (addr-start)%2!=0 {
		return "",fmt.Errorf("share string outside buffer")
	}
	remaining:=(uintptr(length)-(addr-start))/2
	if remaining>32768 {remaining=32768}
	chars:=unsafe.Slice(p,int(remaining))
	for i,c:=range chars {
		if c==0 {
			if i==0 {return "",fmt.Errorf("empty share string")}
			return syscall.UTF16ToString(chars[:i]),nil
		}
	}
	return "",fmt.Errorf("unterminated share string")
}

// ntdsRegistryPath returns the exact registry string and type, not a
// resolved path or proof that its volume is covered by a native backup.
func ntdsRegistryPath(name string) (RegistryPath,error) {
	var result RegistryPath
	keyName,err:=syscall.UTF16PtrFromString(`SYSTEM\CurrentControlSet\Services\NTDS\Parameters`)
	if err!=nil {return result,err}
	valueName,err:=syscall.UTF16PtrFromString(name)
	if err!=nil {return result,err}
	var key syscall.Handle
	if err:=syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE,keyName,0,syscall.KEY_QUERY_VALUE,&key);err!=nil {return result,fmt.Errorf("open NTDS Parameters registry for %s: %w",name,err)}
	defer syscall.RegCloseKey(key)
	var kind,length uint32
	if err:=syscall.RegQueryValueEx(key,valueName,nil,&kind,nil,&length);err!=nil {return result,fmt.Errorf("NTDS registry %s: %w",name,err)}
	if length<2 || length>65536 || length%2!=0 {return result,fmt.Errorf("invalid registry path length")}
	buf:=make([]uint16,length/2)
	if err:=syscall.RegQueryValueEx(key,valueName,nil,&kind,(*byte)(unsafe.Pointer(&buf[0])),&length);err!=nil {return result,fmt.Errorf("read NTDS registry %s: %w",name,err)}
	if length<2 || length%2!=0 || int(length/2)>len(buf) {return result,fmt.Errorf("invalid returned registry length")}
	buf=buf[:length/2]
	switch kind {
	case syscall.REG_SZ: result.Kind="REG_SZ"
	case syscall.REG_EXPAND_SZ: result.Kind="REG_EXPAND_SZ"
	default: return result,fmt.Errorf("unexpected registry path type %d",kind)
	}
	if buf[len(buf)-1]!=0 {return result,fmt.Errorf("registry string not terminated")}
	for _,c:=range buf[:len(buf)-1] {if c==0 {return result,fmt.Errorf("embedded NUL in registry path")}}
	result.Value=syscall.UTF16ToString(buf)
	if result.Value=="" {return result,fmt.Errorf("empty registry path")}
	return result,nil
}
