// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"testing"
	"unsafe"
)

func TestVSSComponentNativeLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if err := validateVSSComponentLayout(); err != nil {
			t.Fatal(err)
		}
	} else if validateVSSComponentLayout() == nil {
		t.Fatal("unsupported ABI accepted")
	}
}

func TestVSSMetadataBudget(t *testing.T) {
	b := vssMetadataBudget{entries: 3, units: 10}
	if err := b.takeEntries(2); err != nil {
		t.Fatal(err)
	}
	if b.takeEntries(2) == nil || b.entries != 1 {
		t.Fatal("entry budget overflow accepted or modified")
	}
	if err := b.takeUnits(10); err != nil {
		t.Fatal(err)
	}
	if b.takeUnits(1) == nil || b.takeUnits(32769) == nil {
		t.Fatal("string limit exceeded")
	}
}

func TestVSSNativeBool(t *testing.T) {
	for _, n := range []uint8{0, 1} {
		got, err := vssBool(n)
		if err != nil || got != (n == 1) {
			t.Fatalf("bool %d: %v %v", n, got, err)
		}
	}
	if _, err := vssBool(2); err == nil {
		t.Fatal("invalid native bool accepted")
	}
}
