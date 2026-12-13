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

// ADDirectoryServicesObservation is a read-only service coverage inventory.
// It is not a complete DNS export, a security backup or a recovery point.
type ADDirectoryServicesObservation struct {
	ObservedUTC time.Time `json:"observed_utc"`
	Host ad.Identity `json:"host"`
	Services []ad.ADServiceObservation `json:"services"`
	RegistryRequirements []ad.ADRegistryRequirement `json:"registry_requirements"`
	DNS *ADDNSObservation `json:"dns,omitempty"`
	DNSState string `json:"dns_state"`
	OutstandingRequirements []string `json:"outstanding_requirements"`
	Blockers []string `json:"blockers"`
	State string `json:"state"`
	CaptureState string `json:"capture_state"`
	RecoveryState string `json:"recovery_state"`
}

func InspectADDirectoryServices() (ADDirectoryServicesObservation,error) {
	id,err:=ad.DiscoverLocal()
	if err!=nil{return ADDirectoryServicesObservation{},err}
	services,err:=ad.ObserveADServices()
	if err!=nil{return ADDirectoryServicesObservation{},err}
	keys,err:=ad.ObserveADRegistryRequirements()
	if err!=nil{return ADDirectoryServicesObservation{},err}
	out:=buildADDirectoryServices(id,services,keys,inspectADDNS)
	out.ObservedUTC=time.Now().UTC()
	return out,nil
}

func buildADDirectoryServices(id ad.Identity, services []ad.ADServiceObservation, keys []ad.ADRegistryRequirement, dns func()(ADDNSObservation,error)) ADDirectoryServicesObservation {
	out:=ADDirectoryServicesObservation{
		Host:id,Services:services,RegistryRequirements:keys,
		DNSState:"dns_service_not_observed",Blockers:make([]string,0),
		OutstandingRequirements:[]string{
			"directory_database_and_sysvol_consistent_capture",
			"complete_dns_configuration_and_non_directory_zone_data",
			"security_state_and_registry_restore_compatibility",
			"service_configuration_and_authorized_restore_order",
			"encrypted_recovery_set_and_independent_recovery_authority",
		},
		State:"service_requirements_observed_coverage_unverified",
		CaptureState:"not_performed",RecoveryState:"not_performed",
	}
	for _,s:=range services {
		if s.Required && s.State!="running" {
			out.Blockers=append(out.Blockers,fmt.Sprintf("required service %s: %s",s.Name,s.State))
		}
		if strings.EqualFold(s.Name,"DNS") {
			switch s.State {
			case "running":
				d,err:=dns()
				if err!=nil {
					out.DNSState="dns_provider_unavailable"
					out.Blockers=append(out.Blockers,"DNS provider: "+err.Error())
				}else{out.DNS=&d;out.DNSState=d.State}
			case "not_installed":
				out.DNSState="dns_role_not_installed"
				out.OutstandingRequirements=append(out.OutstandingRequirements,"external_dns_dependency_validation")
			default:
				out.DNSState="dns_service_not_ready_for_provider"
				out.Blockers=append(out.Blockers,"local DNS service unavailable for discovery")
			}
		}
		if (s.Name=="CertSvc" || s.Name=="DHCPServer" || s.Name=="IAS") && s.State!="not_installed" {
			out.OutstandingRequirements=append(out.OutstandingRequirements,"separate_service_profile:"+s.Name)
		}
	}
	if out.DNSState=="dns_service_not_observed"{out.Blockers=append(out.Blockers,"DNS service observation missing")}
	for _,key:=range keys {
		if key.State=="key_access_unavailable"{
			out.Blockers=append(out.Blockers,"configuration key access unavailable: "+key.Role)
		}
	}
	if len(out.Blockers)>0{out.State="service_requirements_review_required"}
	return out
}
