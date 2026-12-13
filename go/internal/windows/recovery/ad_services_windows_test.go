// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"testing"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADDNSProviderDecode(t *testing.T) {
	raw:=[]byte(`{"zones":[{"name":"example.test","type":"Primary","directory_integrated":true,"auto_created":false,"reverse_lookup":false,"zone_file":null},{"name":"external.test","type":"Primary","directory_integrated":false,"auto_created":false,"reverse_lookup":false,"zone_file":"external.dns"},{"name":"forward.test","type":"Forwarder","directory_integrated":false,"auto_created":false,"reverse_lookup":false,"zone_file":null}],"forwarders":["192.0.2.2","192.0.2.1"],"use_root_hint":false,"recursion_enabled":true}`)
	out,err:=decodeADDNS(raw)
	if err!=nil || len(out.Zones)!=3 || out.Zones[1].RecoveryRequirement!="non_directory_zone_data_and_configuration_required" ||
		out.Zones[2].RecoveryRequirement!="conditional_forwarder_configuration_required" || out.Forwarders[0]!="192.0.2.2" ||
		out.CoverageState!="not_established" {t.Fatalf("DNS observation %+v %v",out,err)}
	for _,bad:=range []string{
		`{}`,
		`{"zones":[],"forwarders":[],"recursion_enabled":true}`,
		`{"zones":[],"forwarders":["invalid"],"use_root_hint":true,"recursion_enabled":true}`,
		`{"zones":[{"name":"x","type":"Primary","auto_created":false,"reverse_lookup":false}],"forwarders":[],"use_root_hint":true,"recursion_enabled":true}`,
		`{"zones":[],"forwarders":[],"use_root_hint":true,"recursion_enabled":true} {}`,
	}{
		if _,err:=decodeADDNS([]byte(bad));err==nil{t.Fatalf("invalid DNS evidence accepted: %s",bad)}
	}
}

func TestADServiceRequirementsPreserveFailure(t *testing.T) {
	services:=[]ad.ADServiceObservation{
		{Name:"NTDS",Required:true,State:"stopped"},
		{Name:"DNS",State:"running"},
		{Name:"CertSvc",State:"running"},
	}
	out:=buildADDirectoryServices(ad.Identity{},services,nil,func()(ADDNSObservation,error){return ADDNSObservation{},errors.New("provider failed")})
	if len(out.Blockers)!=2 || out.DNSState!="dns_provider_unavailable" || out.State!="service_requirements_review_required" ||
		out.CaptureState!="not_performed" || out.RecoveryState!="not_performed" {t.Fatalf("failure lost: %+v",out)}
	found:=false
	for _,r:=range out.OutstandingRequirements{if r=="separate_service_profile:CertSvc"{found=true}}
	if !found{t.Fatal("installed CA role not identified")}
	out=buildADDirectoryServices(ad.Identity{},[]ad.ADServiceObservation{{Name:"DNS",State:"not_installed"}},nil,func()(ADDNSObservation,error){t.Fatal("provider called on absent DNS");return ADDNSObservation{},nil})
	if out.DNSState!="dns_role_not_installed"{t.Fatalf("absent role lost: %+v",out)}
}
