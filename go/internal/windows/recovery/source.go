// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"sort"
	"strings"
)

// SourceComponent retains the evidence for each required AD path independently
// of the deduplicated volume set. It is not VSS writer coverage evidence.
type SourceComponent struct {
	Component string `json:"component"`
	ConfiguredPath string `json:"configured_path"`
	ResolvedPath string `json:"resolved_path"`
	VolumeGUID string `json:"volume_guid"`
	DiskNumber uint32 `json:"disk_number"`
}

func guidRoot(path string) (string,error) {
	if len(path)<49 || !strings.EqualFold(path[:11],`\\?\Volume{`) ||
		path[47:49]!=`}\` || !uuid(strings.ToLower(path[11:47]),false) {
		return "",fmt.Errorf("not a local volume GUID path")
	}
	return `\\?\Volume{`+strings.ToLower(path[11:47])+`}\`,nil
}

func explicitSourceArgument(target string,sources []Target) (string,error) {
	t,err:=guidRoot(target)
	if err!=nil || len(target)!=49 {return "",fmt.Errorf("invalid destination volume")}
	if len(sources)==0 || len(sources)>256 {return "",fmt.Errorf("invalid source volume count")}
	seen:=map[string]bool{}
	volumes:=[]string{}
	for _,s:=range sources {
		g,err:=guidRoot(s.VolumeGUID)
		if err!=nil || len(s.VolumeGUID)!=49 {return "",fmt.Errorf("invalid source volume")}
		if g==t {return "",fmt.Errorf("destination in source volume set")}
		if !seen[g] {volumes=append(volumes,g);seen[g]=true}
	}
	sort.Strings(volumes)
	return "-include:"+strings.Join(volumes,","),nil
}
