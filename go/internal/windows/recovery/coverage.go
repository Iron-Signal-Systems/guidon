// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"sort"
)

// RequiredVolume preserves why a volume must be present in the catalog.
type RequiredVolume struct {
	VolumeGUID string `json:"volume_guid"`
	DiskNumber uint32 `json:"disk_number"`
	ADSource bool `json:"ad_source"`
	ProviderCritical bool `json:"provider_critical"`
}

// CaptureCoverage describes expected and observed catalog volume identities.
// It does not establish that catalog data is authentic or restorable.
type CaptureCoverage struct {
	State string `json:"state"`
	Missing []string `json:"missing"`
	Unexpected []string `json:"unexpected"`
}

func unionRequired(target Target,adSources,critical []Target) ([]RequiredVolume,error) {
	if len(adSources)==0 || len(critical)==0 || len(adSources)>256 || len(critical)>256 {
		return nil,fmt.Errorf("missing or excessive required volume inventory")
	}
	dest,err:=guidRoot(target.VolumeGUID)
	if err!=nil || len(target.VolumeGUID)!=49 {return nil,fmt.Errorf("invalid destination identity")}
	vols:=map[string]RequiredVolume{}
	for i,list:=range [][]Target{adSources,critical} {
		for _,v:=range list {
			g,err:=guidRoot(v.VolumeGUID)
			if err!=nil || len(v.VolumeGUID)!=49 {return nil,fmt.Errorf("invalid required volume identity")}
			if g==dest || v.DiskNumber==target.DiskNumber {return nil,fmt.Errorf("destination overlaps required volume %s",g)}
			r,ok:=vols[g]
			if ok && r.DiskNumber!=v.DiskNumber {return nil,fmt.Errorf("inconsistent volume disk mapping")}
			r.VolumeGUID=g
			r.DiskNumber=v.DiskNumber
			if i==0 {r.ADSource=true} else {r.ProviderCritical=true}
			vols[g]=r
		}
	}
	if len(vols)>256 {return nil,fmt.Errorf("excessive combined source inventory")}
	out:=make([]RequiredVolume,0,len(vols))
	for _,v:=range vols {out=append(out,v)}
	sort.Slice(out,func(i,j int)bool{return out[i].VolumeGUID<out[j].VolumeGUID})
	return out,nil
}

// compareCatalogVolumes reports exact set equality. Missing or extra
// volumes prevent acceptance of this initial exact-scope capture profile.
func compareCatalogVolumes(required []RequiredVolume,observed []string) (CaptureCoverage,error) {
	c:=CaptureCoverage{State:"not_established",Missing:[]string{},Unexpected:[]string{}}
	if len(required)==0 || len(required)>256 || len(observed)>256 {return c,fmt.Errorf("invalid catalog comparison size")}
	want:=map[string]bool{}
	have:=map[string]bool{}
	for _,r:=range required {
		g,err:=guidRoot(r.VolumeGUID)
		if err!=nil || len(r.VolumeGUID)!=49 || want[g] || (!r.ADSource && !r.ProviderCritical) {return c,fmt.Errorf("invalid required catalog volume")}
		want[g]=true
	}
	for _,v:=range observed {
		g,err:=guidRoot(v)
		if err!=nil || len(v)!=49 || have[g] {return c,fmt.Errorf("invalid or duplicate catalog volume")}
		have[g]=true
	}
	for g:=range want {if !have[g] {c.Missing=append(c.Missing,g)}}
	for g:=range have {if !want[g] {c.Unexpected=append(c.Unexpected,g)}}
	sort.Strings(c.Missing)
	sort.Strings(c.Unexpected)
	if len(c.Missing)!=0 || len(c.Unexpected)!=0 {c.State="mismatch"} else {c.State="volume_set_matches"}
	return c,nil
}
