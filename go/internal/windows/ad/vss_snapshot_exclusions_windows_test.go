// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import "testing"

func TestVSSMetadataEx2State(t *testing.T) {
	for _, tc := range []struct {
		hr uintptr
		state string
		fail bool
	}{
		{0, "extended_interface_observed", false},
		{vssNoInterface, "extended_interface_unavailable", false},
		{1, "", true},
		{0x80070005, "", true},
	} {
		state, err := vssEx2State(tc.hr)
		if state != tc.state || (err != nil) != tc.fail {
			t.Fatalf("HRESULT %#x: state=%q err=%v", tc.hr, state, err)
		}
	}
	if got := vssGUID(vssMetadataEx2IID); got != "ce115780-a611-431b-b57f-c38303ab6aee" {
		t.Fatalf("incorrect metadata IID: %s", got)
	}
}
