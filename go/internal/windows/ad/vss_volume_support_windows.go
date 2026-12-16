// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	VSSVolumeSupportObserved    = "vss_provider_support_observed"
	VSSVolumeSupportUnsupported = "vss_provider_support_not_observed"
	VSSVolumeSupportFailed      = "vss_volume_support_query_failed"
	VSSVolumeSupportInvalid     = "vss_volume_support_result_invalid"
)

// VSSVolumeSupportObservation is the result of querying GUID_NULL (any
// provider) in the default backup context. It establishes neither a selected
// provider nor available snapshot capacity, successful capture or recovery.
type VSSVolumeSupportObservation struct {
	VolumeGUID string  `json:"volume_guid"`
	State      string  `json:"state"`
	HRESULT    *uint32 `json:"hresult,omitempty"`
	Diagnostic string  `json:"diagnostic,omitempty"`
}

// DiscoverVSSComponentsWithVolumeSupport performs the same native Identify
// discovery as DiscoverVSSComponents and queries only the exact local volume
// roots returned by the supplied inventory reviewer. An empty reviewed set
// makes no capability queries. The COM requester never leaves its OS thread;
// no component selection, snapshot set, or backup/restore event is issued.
func DiscoverVSSComponentsWithVolumeSupport(review func(VSSInventory) ([]string, error)) ([]VSSVolumeSupportObservation, error) {
	if runtime.GOARCH != "amd64" {
		return nil, fmt.Errorf("unsupported VSS volume support ABI")
	}
	if review == nil {
		return nil, fmt.Errorf("missing VSS volume inventory reviewer")
	}
	out := []VSSVolumeSupportObservation{}
	_, err := discoverVSS(true, func(inventory VSSInventory, backup *vssInterface) error {
		volumes, err := review(inventory)
		if err != nil {
			return err
		}
		if len(volumes) == 0 {
			return nil
		}
		// Validate the entire set before any native capability query.
		if err := validateADSnapshotVolumes(volumes); err != nil {
			return err
		}
		for _, volume := range volumes {
			out = append(out, queryVSSVolumeSupport(backup, volume))
		}
		return nil
	})
	return out, err
}

// queryVSSVolumeSupport shares the existing verified IVssBackupComponents
// slot with the authorized capture requester. Both callers supply validated
// canonical volume roots. On AMD64, pass the by-value GUID indirectly using
// aligned zeroed storage, and keep the native arguments alive through return.
// https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-isvolumesupported
func queryVSSVolumeSupport(backup *vssInterface, volume string) VSSVolumeSupportObservation {
	p, err := syscall.UTF16PtrFromString(volume)
	if err != nil {
		return VSSVolumeSupportObservation{VolumeGUID: volume, State: VSSVolumeSupportInvalid, Diagnostic: err.Error()}
	}
	provider := [2]uint64{} // GUID_NULL, not an identified provider.
	supported := int32(-1)  // Sentinel: do not accept an unwritten BOOL.
	hr, _, _ := syscall.SyscallN(backupSlot(backup, vssIsVolumeSupported),
		uintptr(unsafe.Pointer(backup)), uintptr(unsafe.Pointer(&provider[0])),
		uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&supported)))
	runtime.KeepAlive(backup)
	runtime.KeepAlive(&provider)
	runtime.KeepAlive(p)
	runtime.KeepAlive(&supported)
	return interpretVSSVolumeSupport(volume, uint32(hr), supported)
}

// Only S_OK and an explicit 0 or 1 are accepted. Other HRESULTs and
// unexpected/unwritten BOOLs are retained as review-required observations;
// absence of a positive result is not proof of unsupported media.
func interpretVSSVolumeSupport(volume string, hr uint32, supported int32) VSSVolumeSupportObservation {
	out := VSSVolumeSupportObservation{VolumeGUID: volume, HRESULT: &hr}
	switch {
	case hr != 0:
		out.State = VSSVolumeSupportFailed
		out.Diagnostic = fmt.Sprintf("IsVolumeSupported HRESULT 0x%08x", hr)
	case supported == 1:
		out.State = VSSVolumeSupportObserved
	case supported == 0:
		out.State = VSSVolumeSupportUnsupported
		out.Diagnostic = "no supporting VSS provider reported"
	default:
		out.State = VSSVolumeSupportInvalid
		out.Diagnostic = fmt.Sprintf("unexpected IsVolumeSupported BOOL %d", supported)
	}
	return out
}
