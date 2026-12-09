// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// Preflight describes prospective storage, not full critical-volume coverage.
type Preflight struct {
	ObservedUTC time.Time `json:"observed_utc"`
	DomainGUID string `json:"domain_guid"`
	Destination Target `json:"destination"`
	DestinationLayout DiskLayout `json:"destination_layout"`
	SourceDiskLayouts []DiskLayout `json:"observed_source_disk_layouts"`
	ObservedSources []Target `json:"observed_source_volumes"`
	MinimumAvailableBytes uint64 `json:"minimum_available_bytes"`
	DestinationState string `json:"destination_state"`
	CriticalVolumeState string `json:"critical_volume_state"`
	AuthorizationState string `json:"authorization_state"`
	CaptureState string `json:"capture_state"`
}

// InspectDestination performs read-only checks. It does not reserve storage
// or grant authorization. Native critical-volume discovery is still required.
func InspectDestination(drive string,minimum uint64) (Preflight,error) {
	var p Preflight
	root,err:=driveRoot(drive)
	if err!=nil {return p,err}
	t,err:=inspectVolume(root)
	if err!=nil {return p,err}
	if err:=requireFresh(root);err!=nil {return p,err}
	if err:=validateCapacity(t,minimum);err!=nil {return p,err}
	meta,err:=ad.DiscoverRecoveryMetadata()
	if err!=nil {return p,err}
	win,err:=windowsDirectory()
	if err!=nil {return p,err}
	paths:=[]string{win,meta.SYSVOLSubscription.RootPath}
	for _,share:=range meta.Shares {paths=append(paths,share.Path)}
	for _,v:=range meta.NTDSPaths {
		if v.Kind!="REG_SZ" {return p,fmt.Errorf("unresolved NTDS path type %s",v.Kind)}
		paths=append(paths,v.Value)
	}
	seen:=map[string]bool{}
	for _,path:=range paths {
		r,err:=pathVolume(path)
		if err!=nil {return p,err}
		v,err:=inspectVolume(r)
		if err!=nil {return p,err}
		key:=strings.ToLower(v.VolumeGUID)
		if !seen[key] {p.ObservedSources=append(p.ObservedSources,v);seen[key]=true}
	}
	if err:=checkSeparate(t,p.ObservedSources);err!=nil {return p,err}
	p.DestinationLayout,p.SourceDiskLayouts,err=inspectCaptureLayouts(t,p.ObservedSources)
	if err!=nil {return p,err}
	p.ObservedUTC=time.Now().UTC()
	p.DomainGUID=meta.Topology.Identity.DomainGUID
	p.Destination=t
	p.MinimumAvailableBytes=minimum
	p.DestinationState="fresh_destination_observed"
	p.CriticalVolumeState="not_observed"
	p.AuthorizationState="not_established"
	p.CaptureState="not_performed"
	return p,nil
}
