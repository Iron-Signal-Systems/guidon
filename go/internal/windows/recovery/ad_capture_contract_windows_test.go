// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADCaptureContractNeverAuthorizes(t *testing.T) {
	id:=ad.Identity{Hostname:"dc",DomainGUID:"guid",DomainDNS:"example.test",ForestDNS:"example.test",OSBuild:14393,MachineRole:"primary_domain_controller",OSProductType:2}
	p:=ADFilePreview{State:"live_file_preview_observed",Matches:[]ADPreviewMatch{{Path:"file"}},Boundary:ADRecoveryBoundaryObservation{
		Candidate:ADRecoveryScopeCandidate{Host:id,State:"candidate_only_coverage_unverified",SelectedWriters:[]ad.VSSWriterObservation{{WriterID:"writer"}}},
	}}
	s:=ADDirectoryServicesObservation{Host:id,State:"service_requirements_observed_coverage_unverified",Services:[]ad.ADServiceObservation{{Name:"NTDS",State:"running"}}}
	out,err:=assembleADCaptureContract(p,s)
	if err!=nil || out.State!="capture_execution_blocked" || out.AuthorizationState!="not_performed" || out.CaptureState!="not_performed" || out.Destination!=nil{
		t.Fatalf("incorrect contract: %+v %v",out,err)
	}
	if len(out.Gates)!=10{t.Fatalf("missing mandatory gates: %+v",out.Gates)}
	for _,g:=range out.Gates{if g.State=="passed" || g.State=="authorized"{t.Fatalf("false positive gate %+v",g)}}
	p.Issues=[]ADPreviewIssue{{Reason:"missing"}}
	out,err=assembleADCaptureContract(p,s)
	if err!=nil || out.Gates[1].State!="blocked"{t.Fatalf("preview issue lost: %+v %v",out,err)}
	s.Host.DomainGUID="different"
	if _,err:=assembleADCaptureContract(p,s);err==nil{t.Fatal("mixed host evidence accepted")}
}

func TestADCaptureObservedSourceVolumes(t *testing.T) {
	other:=`\\?\Volume{22222222-2222-4222-8222-222222222222}\`
	c:=ADRecoveryScopeCandidate{ObservedVolumes:[]string{candidateVolume,candidateVolume},ConfiguredPaths:[]ADPathCorrelation{
		{Path:ADWriterPathObservation{VolumeGUID:other,State:"root_volume_observed"}},
	}}
	ids,err:=observedADSourceGUIDs(c,candidateVolume)
	if err!=nil || len(ids)!=2 || ids[0]!=candidateVolume || ids[1]!=other{t.Fatalf("source set %v %v",ids,err)}
	c.ObservedVolumes=append(c.ObservedVolumes,"invalid")
	if _,err:=observedADSourceGUIDs(c,candidateVolume);err==nil{t.Fatal("invalid source accepted")}
}
