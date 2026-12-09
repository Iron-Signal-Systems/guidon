// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"testing"
	"unsafe"
)

func TestNativeLayouts(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("initial target is Windows x64")
	}
	if unsafe.Sizeof(domainInfo{}) != 48 || unsafe.Offsetof(domainInfo{}.GUID) != 32 {
		t.Fatal("unexpected DSROLE layout")
	}
	if unsafe.Sizeof(osVersion{}) != 284 || unsafe.Offsetof(osVersion{}.ProductType) != 282 {
		t.Fatal("unexpected OSVERSIONINFOEXW layout")
	}
}
func TestNativeName(t *testing.T) {
	if s, err := nativeName(nil); s != "" || err != nil {
		t.Fatal("nil string result")
	}
	v := [4]uint16{'d', 'c', 0, 0}
	if s, err := nativeName(&v[0]); s != "dc" || err != nil {
		t.Fatalf("unexpected native string %q %v", s, err)
	}
	var full [256]uint16
	for n := range full {
		full[n] = 'a'
	}
	if _, err := nativeName(&full[0]); err == nil {
		t.Fatal("accepted unterminated name")
	}
}
