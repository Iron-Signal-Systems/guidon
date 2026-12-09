// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

const maxCatalogBytes=64<<10

// CatalogSet describes structured WSB catalog metadata, not verified bytes.
type CatalogSet struct {
	VersionID string `json:"version_id"`
	BackupSetID string `json:"backup_set_id"`
	SnapshotID string `json:"snapshot_id"`
	BackupUTC time.Time `json:"backup_utc"`
	RecoveryTypes []string `json:"recovery_types"`
	VSSOption string `json:"vss_option"`
	Volumes []string `json:"volumes"`
}

type CatalogObservation struct {
	DestinationGUID string `json:"destination_volume_guid"`
	Machine string `json:"machine"`
	Sets []CatalogSet `json:"sets"`
	ObservedUTC time.Time `json:"observed_utc"`
}

type CatalogEvidence struct {
	OperationID string `json:"operation_id"`
	PlanSHA256 string `json:"plan_sha256"`
	DestinationGUID string `json:"destination_volume_guid"`
	DestinationDiskID string `json:"destination_disk_id"`
	Set CatalogSet `json:"set"`
	Coverage CaptureCoverage `json:"coverage"`
	State string `json:"state"`
	ObservedUTC time.Time `json:"observed_utc"`
}

func decodeCatalog(raw []byte) ([]CatalogSet,error) {
	if len(raw)==0 || len(raw)>maxCatalogBytes {return nil,fmt.Errorf("invalid catalog output size")}
	d:=json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var sets []CatalogSet
	if err:=d.Decode(&sets);err!=nil {return nil,err}
	if _,err:=d.Token();err!=io.EOF {return nil,fmt.Errorf("trailing catalog output")}
	if sets==nil || len(sets)>128 {return nil,fmt.Errorf("invalid catalog set count")}
	ids:=map[string]bool{}
	for i:=range sets {
		s:=&sets[i]
		s.BackupSetID=strings.ToLower(s.BackupSetID)
		s.SnapshotID=strings.ToLower(s.SnapshotID)
		if !uuid(s.BackupSetID,false) || !uuid(s.SnapshotID,false) ||
			s.BackupSetID=="00000000-0000-0000-0000-000000000000" ||
			s.SnapshotID=="00000000-0000-0000-0000-000000000000" ||
			ids[s.BackupSetID] || s.BackupUTC.IsZero() ||
			len(s.VersionID)!=16 || len(s.Volumes)==0 || len(s.Volumes)>256 ||
			len(s.RecoveryTypes)==0 || len(s.RecoveryTypes)>16 || s.VSSOption=="" {
			return nil,fmt.Errorf("invalid catalog set identity or inventory")
		}
		if _,err:=time.Parse("01/02/2006-15:04",s.VersionID);err!=nil {return nil,fmt.Errorf("invalid native version ID")}
		ids[s.BackupSetID]=true
		seen:=map[string]bool{}
		for j,id:=range s.Volumes {
			if len(id)==48 && strings.HasSuffix(id,"}") {id+=`\`}
			g,err:=guidRoot(id)
			if err!=nil || len(id)!=49 || seen[g] {return nil,fmt.Errorf("invalid or duplicate catalog volume")}
			seen[g]=true
			s.Volumes[j]=g
		}
	}
	return sets,nil
}

// verifyCatalog binds the single set on a previously fresh dedicated disk
// to a known native exit-zero execution. Never select merely the latest set.
func verifyCatalog(r reservationRecord,required []RequiredVolume,result nativeCaptureResult,obs CatalogObservation) (CatalogEvidence,error) {
	e:=CatalogEvidence{OperationID:r.OperationID,PlanSHA256:r.PlanSHA256,DestinationGUID:r.DestinationGUID,DestinationDiskID:r.DestinationDiskID,State:"catalog_unverified",ObservedUTC:obs.ObservedUTC}
	if result.State!=string(stageExitZero) || result.ExitCode!=0 || result.ProcessID<=0 ||
		result.StartedUTC.IsZero() || result.FinishedUTC.Before(result.StartedUTC) ||
		obs.ObservedUTC.Before(result.FinishedUTC) || obs.DestinationGUID!=r.DestinationGUID {
		return e,fmt.Errorf("catalog not bound to recorded native exit")
	}
	if len(obs.Sets)!=1 {return e,fmt.Errorf("expected exactly one set on fresh destination, observed %d",len(obs.Sets))}
	s:=obs.Sets[0]
	e.Set=s
	// WSB backup time can be rounded to a minute. Do not accept a backup
	// whose reported timestamp is outside the observed capture interval.
	if s.BackupUTC.Before(result.StartedUTC.Truncate(time.Minute)) || s.BackupUTC.After(result.FinishedUTC) {
		return e,fmt.Errorf("catalog backup time outside capture interval")
	}
	kinds:=map[string]bool{}
	for _,v:=range s.RecoveryTypes {kinds[strings.TrimSpace(v)]=true}
	for _,v:=range []string{"Volumes","SystemState","BareMetalRecovery"} {
		if !kinds[v] {return e,fmt.Errorf("required recovery type %s missing",v)}
	}
	if s.VSSOption!="VssCopyBackup" {return e,fmt.Errorf("catalog does not identify VSS copy backup")}
	c,err:=compareCatalogVolumes(required,s.Volumes)
	e.Coverage=c
	if err!=nil {return e,err}
	if c.State!="volume_set_matches" {return e,fmt.Errorf("catalog volume coverage mismatch")}
	e.State="catalog_scope_matches_integrity_unverified"
	return e,nil
}
