// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import "testing"

func TestVSSAsyncCompletion(t *testing.T) {
	for _, status := range []uint32{0, vssAsyncPending, 0x0004230b, 0x80042301} {
		if vssFinished(status) == nil {
			t.Fatalf("accepted non-finished status %#x", status)
		}
	}
	if err := vssFinished(vssAsyncFinished); err != nil {
		t.Fatal(err)
	}
}

func TestVSSHRESULT(t *testing.T) {
	if vssOK("test", 0x80070005) == nil {
		t.Fatal("accepted failed HRESULT")
	}
	if err := vssOK("test", 0); err != nil {
		t.Fatal(err)
	}
}
