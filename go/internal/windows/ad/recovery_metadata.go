// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// RecoveryMetadata records configuration observed before capture, not a recovery point.
type RecoveryMetadata struct {
	Topology DirectoryTopology `json:"topology"`
	ObservedUTC time.Time `json:"observed_utc"`
	Sites []string `json:"site_dns"`
	Subnets []Subnet `json:"subnets"`
	DirectoryDNSZones []DirectoryDNSZone `json:"directory_dns_zones"`
	DNSPartitionsExamined []string `json:"dns_partitions_examined"`
	ObjectCounts map[string]int `json:"directory_object_counts"`
	GroupPolicies []NamedDirectoryObject `json:"group_policies"`
	ManagedAccounts []ManagedAccount `json:"managed_service_accounts"`
	Shares []Share `json:"shares"`
	SYSVOLSubscription SYSVOLSubscription `json:"sysvol_subscription"`
	NTDSPaths map[string]RegistryPath `json:"ntds_paths"`
	HealthState string `json:"health_state"`
	CriticalVolumeState string `json:"critical_volume_state"`
}

type Subnet struct {
	Prefix string `json:"prefix"`
	SiteDN *string `json:"site_dn"`
}

type DirectoryDNSZone struct {
	Name string `json:"name"`
	DN string `json:"dn"`
	NamingContext string `json:"naming_context"`
}

type NamedDirectoryObject struct {
	DN string `json:"dn"`
	Name string `json:"name"`
}

type ManagedAccount struct {
	DN string `json:"dn"`
	SAMAccountName string `json:"sam_account_name"`
	Kind string `json:"kind"`
}

type Share struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type SYSVOLSubscription struct {
	DN string `json:"dn"`
	Enabled bool `json:"enabled"`
	RootPath string `json:"root_path"`
}

type RegistryPath struct {
	Value string `json:"value"`
	Kind string `json:"kind"`
}

func observedSubnet(a attrs, sites map[string]bool) (Subnet,error) {
	var s Subnet
	name,err:=a.required("name")
	if err!=nil {return s,err}
	prefix,err:=netip.ParsePrefix(name)
	if err!=nil || prefix!=prefix.Masked() {
		return s,fmt.Errorf("invalid directory subnet %q",name)
	}
	s.Prefix=prefix.String()
	if _,ok:=a["siteObject"];ok {
		site,err:=a.required("siteObject")
		if err!=nil {return s,err}
		if !sites[strings.ToLower(site)] {return s,fmt.Errorf("subnet references unobserved site")}
		s.SiteDN=&site
	}
	return s,nil
}
