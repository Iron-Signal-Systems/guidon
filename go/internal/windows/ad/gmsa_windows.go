// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// VerifyGroupManagedAccount verifies the exact SID against the gMSA object
// class. It requests no managed passwords or other secret attributes.
func VerifyGroupManagedAccount(sid string) (string, error) {
	id, err := DiscoverLocal()
	if err != nil { return "", err }
	s, err := syscall.StringToSid(sid)
	if err != nil { return "", err }
	n := s.Len()
	if n < 8 || n > 68 { return "", fmt.Errorf("invalid SID length") }
	raw := unsafe.Slice((*byte)(unsafe.Pointer(s)), n)
	var filter strings.Builder
	filter.WriteString("(&(objectClass=msDS-GroupManagedServiceAccount)(objectSid=")
	for _, b := range raw { fmt.Fprintf(&filter, "\\%02x", b) }
	filter.WriteString("))")
	host := id.Hostname
	if !strings.Contains(host, ".") { host += "."+id.DomainDNS }
	l, err := openLDAP(host)
	if err != nil { return "", err }
	defer l.close()
	root, err := l.base("", "dnsHostName", "defaultNamingContext")
	if err != nil { return "", err }
	server, err := root.required("dnsHostName")
	if err != nil || !strings.EqualFold(server, host) { return "", fmt.Errorf("LDAP server identity mismatch") }
	domain, err := root.required("defaultNamingContext")
	if err != nil { return "", err }
	rows, err := l.search(domain, 2, filter.String(), "objectSid", "sAMAccountName")
	if err != nil { return "", err }
	if len(rows) != 1 { return "", fmt.Errorf("token SID does not identify exactly one local-domain gMSA") }
	got, err := decodeSID(rows[0]["objectSid"])
	if err != nil || got != sid { return "", fmt.Errorf("directory SID mismatch") }
	return rows[0].required("sAMAccountName")
}
