// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

func validDigest(s string) bool {
	return strings.HasPrefix(s,"sha256:") && lowerHex(s[7:],64)
}

// VerifyPinnedProposedPolicy requires the verification key to match the
// separately provisioned key pin. The caller must establish pin provenance.
// This function alone is not authorization.
func VerifyPinnedProposedPolicy(payload,signature []byte,key ed25519.PublicKey,pin string,now time.Time) (CapturePolicy,error) {
	if !validDigest(pin) || len(key)!=ed25519.PublicKeySize || digest(key)!=pin {
		return CapturePolicy{},fmt.Errorf("capture authority pin mismatch")
	}
	return VerifyProposedCapturePolicy(payload,signature,key,now)
}

// scopeDigest binds the deterministic scope of an observed plan, excluding
// time and capacity measurements which naturally change between observations.
func scopeDigest(domain string,destination Target,destLayout DiskLayout,sourceLayouts []DiskLayout,components []SourceComponent,required []RequiredVolume) (string,error) {
	domain=strings.ToLower(domain)
	g,err:=guidRoot(destination.VolumeGUID)
	if err!=nil || len(destination.VolumeGUID)!=49 || !uuid(domain,false) ||
		destLayout.DiskNumber!=destination.DiskNumber || !uuid(destLayout.DiskID,false) ||
		len(sourceLayouts)==0 || len(sourceLayouts)>256 || len(components)==0 || len(components)>256 ||
		len(required)==0 || len(required)>256 {return "",fmt.Errorf("invalid capture scope")}
	// Copy every slice before sorting to avoid modifying the observations.
	cloneLayout:=func(l DiskLayout) DiskLayout {
		l.Partitions=append([]Partition(nil),l.Partitions...)
		sort.Slice(l.Partitions,func(i,j int)bool{return l.Partitions[i].Number<l.Partitions[j].Number})
		return l
	}
	diskMap:=map[uint32]bool{}
	sources:=make([]DiskLayout,0,len(sourceLayouts))
	for _,l:=range sourceLayouts {
		if l.DiskNumber==destination.DiskNumber || diskMap[l.DiskNumber] || l.DiskID=="" || len(l.Partitions)==0 || len(l.Partitions)>256 {
			return "",fmt.Errorf("invalid source disk layout in scope")
		}
		diskMap[l.DiskNumber]=true
		sources=append(sources,cloneLayout(l))
	}
	sort.Slice(sources,func(i,j int)bool{return sources[i].DiskNumber<sources[j].DiskNumber})
	volumes:=append([]RequiredVolume(nil),required...)
	seen:=map[string]RequiredVolume{}
	for i,v:=range volumes {
		id,err:=guidRoot(v.VolumeGUID)
		if err!=nil || len(v.VolumeGUID)!=49 || id==g || !diskMap[v.DiskNumber] || (!v.ADSource && !v.ProviderCritical) {
			return "",fmt.Errorf("invalid required volume in scope")
		}
		if _,ok:=seen[id];ok {return "",fmt.Errorf("duplicate scope volume")}
		v.VolumeGUID=id
		seen[id]=v
		volumes[i]=v
	}
	sort.Slice(volumes,func(i,j int)bool{return volumes[i].VolumeGUID<volumes[j].VolumeGUID})
	paths:=append([]SourceComponent(nil),components...)
	names:=map[string]bool{}
	for i,p:=range paths {
		id,err:=guidRoot(p.VolumeGUID)
		v,ok:=seen[id]
		actual,finalErr:=guidRoot(p.ResolvedPath)
		if err!=nil || len(p.VolumeGUID)!=49 || finalErr!=nil || actual!=id || !ok || !v.ADSource || v.DiskNumber!=p.DiskNumber ||
			p.Component=="" || p.ConfiguredPath=="" || names[p.Component] {
			return "",fmt.Errorf("invalid component in scope")
		}
		names[p.Component]=true
		p.VolumeGUID=id
		paths[i]=p
	}
	sort.Slice(paths,func(i,j int)bool{return paths[i].Component<paths[j].Component})
	// Explicit versioned projection, no maps or volatile measurements.
	projection:=struct {
		Schema string `json:"schema"`
		Domain string `json:"domain_guid"`
		Destination string `json:"destination_volume_guid"`
		Disk DiskLayout `json:"destination_layout"`
		Sources []DiskLayout `json:"source_layouts"`
		Components []SourceComponent `json:"components"`
		Volumes []RequiredVolume `json:"required_volumes"`
	}{"guidon.local_capture_scope.v1",domain,g,cloneLayout(destLayout),sources,paths,volumes}
	b,err:=json.Marshal(projection)
	if err!=nil {return "",err}
	return digest(b),nil
}
