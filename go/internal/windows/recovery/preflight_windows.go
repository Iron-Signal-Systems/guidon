// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// Preflight describes prospective storage, not full critical-volume coverage.
type Preflight struct {
	ObservedUTC time.Time `json:"observed_utc"`
	Host string `json:"host"`
	DomainGUID string `json:"domain_guid"`
	Destination Target `json:"destination"`
	DestinationLayout DiskLayout `json:"destination_layout"`
	SourceDiskLayouts []DiskLayout `json:"observed_source_disk_layouts"`
	SourceComponents []SourceComponent `json:"source_components"`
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
	if err!=nil {return p,fmt.Errorf("destination volume %s: %w",root,err)}
	if err:=requireFresh(root);err!=nil {return p,err}
	if err:=validateCapacity(t,minimum);err!=nil {return p,err}
	meta,err:=ad.DiscoverRecoveryMetadata()
	if err!=nil {return p,fmt.Errorf("AD recovery metadata: %w",err)}
	win,err:=windowsDirectory()
	if err!=nil {return p,fmt.Errorf("Windows directory: %w",err)}
	type componentPath struct { name, configured, actual string }
	paths:=[]componentPath{{"windows",win,win},{"dfsr_sysvol_root",meta.SYSVOLSubscription.RootPath,meta.SYSVOLSubscription.RootPath}}
	for _,share:=range meta.Shares {paths=append(paths,componentPath{"share_"+share.Name,share.Path,share.Path})}
	for name,v:=range meta.NTDSPaths {
		actual:=v.Value
		switch v.Kind {
		case "REG_SZ":
		case "REG_EXPAND_SZ":
			actual,err=expandSourcePath(v.Value)
			if err!=nil {return p,fmt.Errorf("%s: %w",name,err)}
		default: return p,fmt.Errorf("unresolved NTDS path type %s",v.Kind)
		}
		paths=append(paths,componentPath{"ntds_"+name,v.Value,actual})
	}
	sort.Slice(paths,func(i,j int)bool{return paths[i].name<paths[j].name})
	seen:=map[string]Target{}
	for _,path:=range paths {
		final,g,err:=resolveSource(path.actual)
		if err!=nil {return p,fmt.Errorf("%s: %w",path.name,err)}
		v,ok:=seen[g]
		if !ok {
			v,err=inspectVolume(g)
			if err!=nil {return p,fmt.Errorf("source volume %s: %w",path.name,err)}
			if !strings.EqualFold(v.VolumeGUID,g) {return p,fmt.Errorf("resolved volume identity changed")}
			seen[g]=v
			p.ObservedSources=append(p.ObservedSources,v)
		}
		p.SourceComponents=append(p.SourceComponents,SourceComponent{Component:path.name,ConfiguredPath:path.configured,ResolvedPath:final,VolumeGUID:g,DiskNumber:v.DiskNumber})
	}
	sort.Slice(p.ObservedSources,func(i,j int)bool{return p.ObservedSources[i].VolumeGUID<p.ObservedSources[j].VolumeGUID})
	if err:=checkSeparate(t,p.ObservedSources);err!=nil {return p,err}
	p.DestinationLayout,p.SourceDiskLayouts,err=inspectCaptureLayouts(t,p.ObservedSources)
	if err!=nil {return p,fmt.Errorf("AD source and destination disk layouts: %w",err)}
	p.ObservedUTC=time.Now().UTC()
	p.Host=meta.Topology.Identity.Hostname
	if !strings.Contains(p.Host,".") {p.Host+="."+meta.Topology.Identity.DomainDNS}
	p.DomainGUID=meta.Topology.Identity.DomainGUID
	p.Destination=t
	p.MinimumAvailableBytes=minimum
	p.DestinationState="fresh_destination_observed"
	p.CriticalVolumeState="not_observed"
	p.AuthorizationState="not_established"
	p.CaptureState="not_performed"
	return p,nil
}
