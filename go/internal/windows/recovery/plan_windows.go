// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"time"
)

// CapturePlan is a read-only observation. No operation claim or authorization
// is created, and no native backup is initiated.
type CapturePlan struct {
	Preflight Preflight `json:"preflight"`
	ObservedUTC time.Time `json:"observed_utc"`
	RequiredVolumes []RequiredVolume `json:"required_volumes"`
	ProviderState string `json:"provider_state"`
	CaptureState string `json:"capture_state"`
	PlanSHA256 string `json:"plan_sha256"`
}

// InspectCapturePlan combines live WSB critical volume observations with
// Guidon's dynamically discovered AD source set.
func InspectCapturePlan(drive string,minimum uint64) (CapturePlan,error) {
	var plan CapturePlan
	p,err:=InspectDestination(drive,minimum)
	if err!=nil {return plan,fmt.Errorf("destination and AD source preflight: %w",err)}
	critical,err:=providerCriticalVolumes()
	if err!=nil {return plan,fmt.Errorf("WSB critical volumes: %w",err)}
	required,err:=unionRequired(p.Destination,p.ObservedSources,critical)
	if err!=nil {return plan,err}
	// Inspect all source disks, not only those containing AD paths.
	all:=append(append([]Target{},p.ObservedSources...),critical...)
	p.DestinationLayout,p.SourceDiskLayouts,err=inspectCaptureLayouts(p.Destination,all)
	if err!=nil {return plan,fmt.Errorf("complete source disk layout: %w",err)}
	for _,v:=range required {
		if v.DiskNumber==p.Destination.DiskNumber {return plan,fmt.Errorf("critical source destination overlap")}
	}
	p.CriticalVolumeState="provider_inventory_observed"
	plan.Preflight=p
	plan.RequiredVolumes=required
	plan.ObservedUTC=time.Now().UTC()
	plan.ProviderState="wsb_critical_volumes_observed"
	plan.CaptureState="not_performed"
	plan.PlanSHA256,err=scopeDigest(p.DomainGUID,p.Destination,p.DestinationLayout,p.SourceDiskLayouts,p.SourceComponents,required)
	if err!=nil {return CapturePlan{},err}
	return plan,nil
}
