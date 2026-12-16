// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import "testing"

func TestADVSSVolumeSupportInterpretation(t *testing.T) {
	const volume = `\\?\Volume{11111111-1111-4111-8111-111111111111}\`
	cases := []struct {
		name  string
		hr    uint32
		value int32
		state string
	}{
		{"supported", 0, 1, VSSVolumeSupportObserved},
		{"unsupported", 0, 0, VSSVolumeSupportUnsupported},
		{"access_denied", 0x80070005, 1, VSSVolumeSupportFailed},
		{"object_not_found", 0x80042308, 0, VSSVolumeSupportFailed},
		{"unexpected_success_code", 1, 1, VSSVolumeSupportFailed},
		{"unwritten_bool", 0, -1, VSSVolumeSupportInvalid},
		{"unexpected_bool", 0, 2, VSSVolumeSupportInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := interpretVSSVolumeSupport(volume, tc.hr, tc.value)
			if got.VolumeGUID != volume || got.HRESULT == nil ||
				*got.HRESULT != tc.hr || got.State != tc.state {
				t.Fatalf("unexpected capability observation: %+v", got)
			}
			if tc.state != VSSVolumeSupportObserved && got.Diagnostic == "" {
				t.Fatal("nonpositive observation lost diagnostic")
			}
		})
	}
	if _, err := DiscoverVSSComponentsWithVolumeSupport(nil); err == nil {
		t.Fatal("missing scope reviewer accepted")
	}
}
