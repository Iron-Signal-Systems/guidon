// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"sort"
	"strings"
)

// protectedAllowDACL accepts only this profile's protected Administrators-owned
// DACL and simple allow ACEs. Inputs must be produced by the same native SDDL
// conversion API, which normalizes numeric masks and trustee aliases.
// The order of allow-only ACEs does not change access-check semantics.
// Never apply this comparison to deny, object, callback, conditional or
// mixed inherited/explicit ACE profiles.
func protectedAllowDACL(s string) ([]string, bool) {
	const prefix = "O:BAD:P"
	if !strings.HasPrefix(s,prefix) {return nil,false}
	s=strings.TrimPrefix(s,prefix)
	aces:=make([]string,0,5)
	for s!="" {
		if len(aces)>=32 || s[0]!='(' {return nil,false}
		end:=strings.IndexByte(s,')')
		if end<0 {return nil,false}
		body:=s[1:end]
		fields:=strings.Split(body,";")
		if len(fields)!=6 || fields[0]!="A" || fields[2]=="" || fields[3]!="" || fields[4]!="" || fields[5]=="" || strings.ContainsAny(body,"()") {return nil,false}
		switch fields[1] {
		case "", "CI", "CIIO":
		default: return nil,false
		}
		aces=append(aces,body)
		s=s[end+1:]
	}
	if len(aces)==0 {return nil,false}
	sort.Strings(aces)
	return aces,true
}

func sameProtectedAllowDACL(actual,expected string) bool {
	a,ok:=protectedAllowDACL(actual)
	if !ok {return false}
	b,ok:=protectedAllowDACL(expected)
	if !ok || len(a)!=len(b) {return false}
	for i:=range a {
		if a[i]!=b[i] {return false}
	}
	return true
}
