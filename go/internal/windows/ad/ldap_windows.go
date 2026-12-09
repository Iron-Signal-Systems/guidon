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

const maxLDAPValue = 1 << 20

type ldapSession struct {
	dll *syscall.LazyDLL
	handle uintptr
}

type ldapTimeval struct { seconds, microseconds int32 }
type ldapBerval struct { length uint32; value *byte }

//go:uintptrescapes
func (l *ldapSession) call(name string, args ...uintptr) uintptr {
	r,_,_:=l.dll.NewProc(name).Call(args...)
	return r
}

func ldapError(op string, status uintptr) error {
	return fmt.Errorf("%s: LDAP status 0x%x",op,uint32(status))
}

func openLDAP(host string) (*ldapSession,error) {
	dir,err:=systemDirectory()
	if err!=nil { return nil,err }
	l:=&ldapSession{dll:syscall.NewLazyDLL(filepath.Join(dir,"wldap32.dll"))}
	for _,name:=range []string{"ldap_initW","ldap_set_optionW","ldap_bind_sW","ldap_unbind","ldap_search_ext_sW","ldap_msgfree","ldap_count_entries","ldap_first_entry","ldap_next_entry","ldap_get_values_lenW","ldap_count_values_len","ldap_value_free_len","LdapGetLastError"} {
		if err:=l.dll.NewProc(name).Find();err!=nil { return nil,err }
	}
	p,err:=syscall.UTF16PtrFromString(host)
	if err!=nil { return nil,err }
	l.handle=l.call("ldap_initW",uintptr(unsafe.Pointer(p)),389)
	runtime.KeepAlive(p)
	if l.handle==0 { return nil,ldapError("ldap_initW",l.call("LdapGetLastError")) }
	// No referral chasing, reconnect, or domain locator fallback. Use LDAP v3
	// and SASL encryption with the current Windows logon; no password input.
	version:=uint32(3)
	timeout:=uint32(15)
	if rc:=l.call("ldap_set_optionW",l.handle,0x11,uintptr(unsafe.Pointer(&version)));rc!=0 {
		l.close()
		return nil,ldapError("LDAP protocol version",rc)
	}
	if rc:=l.call("ldap_set_optionW",l.handle,0x04,uintptr(unsafe.Pointer(&timeout)));rc!=0 {
		l.close()
		return nil,ldapError("LDAP bind time limit",rc)
	}
	options:=[]struct{ code,value uintptr }{
		{0x08,0},{0x91,0},{0x98,1},{0x96,1},{0x9a,0},
	}
	for _,o:=range options {
		if rc:=l.call("ldap_set_optionW",l.handle,o.code,o.value);rc!=0 {
			l.close()
			return nil,ldapError(fmt.Sprintf("ldap_set_optionW(0x%x)",o.code),rc)
		}
	}
	runtime.KeepAlive(&version)
	runtime.KeepAlive(&timeout)
	if rc:=l.call("ldap_bind_sW",l.handle,0,0,0x486);rc!=0 {
		l.close()
		return nil,ldapError("ldap_bind_sW",rc)
	}
	return l,nil
}

func (l *ldapSession) close() { l.call("ldap_unbind",l.handle) }

// search returns only successful, bounded LDAP search results; size-limit or
// timeout results are rejected rather than treated as complete enumeration.
func (l *ldapSession) search(base string,scope uintptr,filter string,names ...string) ([]attrs,error) {
	b,err:=syscall.UTF16PtrFromString(base)
	if err!=nil {return nil,err}
	f,err:=syscall.UTF16PtrFromString(filter)
	if err!=nil {return nil,err}
	p:=make([]*uint16,len(names)+1)
	for n,name:=range names {
		p[n],err=syscall.UTF16PtrFromString(name)
		if err!=nil {return nil,err}
	}
	var msg uintptr
	timeout:=ldapTimeval{seconds:15}
	rc:=l.call("ldap_search_ext_sW",l.handle,uintptr(unsafe.Pointer(b)),scope,uintptr(unsafe.Pointer(f)),uintptr(unsafe.Pointer(&p[0])),0,0,0,uintptr(unsafe.Pointer(&timeout)),1000,uintptr(unsafe.Pointer(&msg)))
	runtime.KeepAlive(b)
	runtime.KeepAlive(f)
	runtime.KeepAlive(p)
	runtime.KeepAlive(&timeout)
	if msg!=0 {defer l.call("ldap_msgfree",msg)}
	if rc!=0 {return nil,ldapError("ldap_search_ext_sW",rc)}
	if msg==0 {return nil,fmt.Errorf("LDAP search returned no result message")}
	count:=uint32(l.call("ldap_count_entries",l.handle,msg))
	if count>1000 {return nil,fmt.Errorf("invalid LDAP entry count %d",count)}
	out:=make([]attrs,0,int(count))
	entry:=l.call("ldap_first_entry",l.handle,msg)
	for n:=uint32(0);n<count;n++ {
		if entry==0 {return nil,fmt.Errorf("LDAP entry list ended early")}
		a:=make(attrs,len(names))
		for i,name:=range names {
			raw:=l.call("ldap_get_values_lenW",l.handle,entry,uintptr(unsafe.Pointer(p[i])))
			runtime.KeepAlive(p)
			if raw==0 {continue}
			v,err:=l.singleValue(raw)
			if err!=nil {return nil,fmt.Errorf("LDAP attribute %s: %w",name,err)}
			a[name]=v
		}
		out=append(out,a)
		entry=l.call("ldap_next_entry",l.handle,entry)
	}
	if entry!=0 {return nil,fmt.Errorf("LDAP entry count mismatch")}
	return out,nil
}

func (l *ldapSession) singleValue(raw uintptr) ([]byte,error) {
	defer l.call("ldap_value_free_len",raw)
	if n:=l.call("ldap_count_values_len",raw);n!=1 {return nil,fmt.Errorf("expected single value, got %d",n)}
	// Windows owns this pointer array until ldap_value_free_len. Reinterpret
	// the returned native pointer bits, never a Go heap address.
	array:=*(***ldapBerval)(unsafe.Pointer(&raw))
	if array==nil || *array==nil {return nil,fmt.Errorf("null LDAP value")}
	v:=*array
	if v.length==0 || v.length>maxLDAPValue || v.value==nil {return nil,fmt.Errorf("invalid LDAP value length %d",v.length)}
	return append([]byte(nil),unsafe.Slice(v.value,int(v.length))...),nil
}

func (l *ldapSession) base(dn string,names ...string) (attrs,error) {
	a,err:=l.search(dn,0,"(objectClass=*)",names...)
	if err!=nil {return nil,err}
	if len(a)!=1 {return nil,fmt.Errorf("expected one LDAP base entry, got %d",len(a))}
	return a[0],nil
}
