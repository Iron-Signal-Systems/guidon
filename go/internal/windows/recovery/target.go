// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"strings"
)

// Target describes a prospective local destination. It is not authorization.
type Target struct {
	Drive string `json:"drive"`
	VolumeGUID string `json:"volume_guid"`
	DiskNumber uint32 `json:"disk_number"`
	FileSystem string `json:"file_system"`
	CapacityBytes uint64 `json:"capacity_bytes"`
	FreeBytes uint64 `json:"free_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
}

func driveRoot(s string) (string,error) {
	if len(s)!=2 || s[1]!=':' || !((s[0]>='A' && s[0]<='Z') || (s[0]>='a' && s[0]<='z')) {
		return "",fmt.Errorf("destination must be a local drive letter, e.g. H:")
	}
	return strings.ToUpper(s)+`\`,nil
}

func validateCapacity(t Target, minimum uint64) error {
	if minimum==0 || t.FreeBytes>t.CapacityBytes || t.AvailableBytes>t.FreeBytes {
		return fmt.Errorf("invalid capacity observation or minimum")
	}
	if t.AvailableBytes<minimum {
		return fmt.Errorf("destination available bytes %d below configured minimum %d",t.AvailableBytes,minimum)
	}
	return nil
}

func checkSeparate(target Target, sources []Target) error {
	if len(sources)==0 || target.VolumeGUID=="" {
		return fmt.Errorf("missing source or destination volume identity")
	}
	for _,s:=range sources {
		if s.VolumeGUID=="" {return fmt.Errorf("missing source volume identity")}
		if strings.EqualFold(s.VolumeGUID,target.VolumeGUID) || s.DiskNumber==target.DiskNumber {
			return fmt.Errorf("destination shares protected source disk %d",s.DiskNumber)
		}
	}
	return nil
}

// captureArgs intentionally provides no arbitrary argument surface. The
// native adapter remains unreachable until the worker authorization exists.
func captureArgs(drive string) ([]string,error) {
	root,err:=driveRoot(drive)
	if err!=nil {return nil,err}
	return []string{"start","backup","-backupTarget:"+root[:2],"-allCritical","-systemState","-vssCopy","-quiet"},nil
}
