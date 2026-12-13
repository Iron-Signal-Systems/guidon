// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADScopeCandidateStableBinding(t *testing.T){
	id:=ad.Identity{Hostname:"DC",DomainGUID:"01234567-89ab-cdef-0123-456789abcdef",DomainDNS:"example.test",ForestDNS:"example.test",OSBuild:14393,OSProductType:2}
	w:=ad.VSSWriterObservation{WriterID:"b2014c9e-8711-4c5c-a5a9-3cf384484757",InstanceID:"one",Details:&ad.VSSWriterDetails{
		Components:[]ad.VSSComponentObservation{{Name:"NTDS",FileSets:[]ad.VSSFileSet{{Path:"D:\\AD",Filespec:"ntds.dit"},{Path:"D:\\AD",Filespec:"edb*.log"}}}},
	}}
	c:=ADCaptureContract{Preview:ADFilePreview{Boundary:ADRecoveryBoundaryObservation{Candidate:ADRecoveryScopeCandidate{
		Host:id,DomainSID:"S-1-5-21-1-2-3",SelectedWriters:[]ad.VSSWriterObservation{w},
		ObservedVolumes:[]string{candidateVolume},
	}}},Services:ADDirectoryServicesObservation{Host:id,Services:[]ad.ADServiceObservation{{Name:"NTDS",State:"running"}}},
		Destination:&ADDestinationObservation{Target:Target{Drive:"H:\\",VolumeGUID:candidateVolume,CapacityBytes:100,AvailableBytes:90},Layout:DiskLayout{DiskID:"11111111-1111-4111-8111-111111111111"},MinimumAvailableBytes:1},
	}
	_,hash,err:=BuildADCaptureScopeCandidate(c)
	if err!=nil{t.Fatal(err)}
	c.ObservedUTC=time.Now()
	c.Preview.Matches=[]ADPreviewMatch{{Path:"new-log"}}
	c.Preview.Boundary.Candidate.SelectedWriters[0].InstanceID="two"
	sets:=w.Details.Components[0].FileSets
	sets[0],sets[1]=sets[1],sets[0]
	c.Destination.Target.AvailableBytes=80
	c.Services.Services[0].State="stopped"
	_,again,err:=BuildADCaptureScopeCandidate(c)
	if err!=nil||again!=hash{t.Fatalf("volatile evidence changed scope: %s %v",again,err)}
	worker:=WorkerIdentity{SID:"S-1-5-21-1-2-3-1001",Account:"worker$",ServiceTokenGroup:true,BackupPrivilegePresent:true}
	profile:=digest([]byte("draft"))
	job:=ADCaptureJob{Host:"dc.example.test",DomainGUID:id.DomainGUID,DomainSID:"S-1-5-21-1-2-3",WorkerSID:worker.SID,
		ScopeSHA256:hash,ProfileSHA256:profile,DestinationDrive:"H:",DestinationVolumeGUID:candidateVolume,DestinationDiskID:c.Destination.Layout.DiskID,MinimumAvailableBytes:1}
	if err:=matchADCaptureScopeCandidate(job,c,worker,profile);err!=nil{t.Fatal(err)}
	worker.ServiceTokenGroup=false
	if err:=matchADCaptureScopeCandidate(job,c,worker,profile);err==nil{t.Fatal("accepted interactive worker observation")}
	worker.ServiceTokenGroup=true
	sets[0].Path="E:\\Moved"
	if err:=matchADCaptureScopeCandidate(job,c,worker,profile);err==nil{t.Fatal("accepted changed writer scope")}
}
