// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// DiscoverTopology reads a bounded view of the forest configuration partition
// and the local domain. No directory writes or peer health claims are made.
func DiscoverTopology() (DirectoryTopology,error) {
	var t DirectoryTopology
	id,err:=DiscoverLocal()
	if err!=nil {return t,err}
	host:=id.Hostname
	if !strings.Contains(host,".") {host+="."+id.DomainDNS}
	l,err:=openLDAP(host)
	if err!=nil {return t,err}
	defer l.close()
	root,err:=l.base("","dnsHostName","defaultNamingContext","rootDomainNamingContext","configurationNamingContext","schemaNamingContext","dsServiceName","domainFunctionality","forestFunctionality","domainControllerFunctionality","isGlobalCatalogReady","isSynchronized")
	if err!=nil {return t,err}
	t.Identity=id
	t.ObservedUTC=time.Now().UTC()
	if t.DirectoryServer,err=root.required("dnsHostName");err!=nil {return t,err}
	if !strings.EqualFold(host,t.DirectoryServer) {return t,fmt.Errorf("LDAP server identity mismatch")}
	if t.DomainNamingContext,err=root.required("defaultNamingContext");err!=nil {return t,err}
	if t.ForestRootNamingContext,err=root.required("rootDomainNamingContext");err!=nil {return t,err}
	config,err:=root.required("configurationNamingContext")
	if err!=nil {return t,err}
	schema,err:=root.required("schemaNamingContext")
	if err!=nil {return t,err}
	localDSA,err:=root.required("dsServiceName")
	if err!=nil {return t,err}
	if t.DomainFunctionality,err=root.number("domainFunctionality");err!=nil {return t,err}
	if t.ForestFunctionality,err=root.number("forestFunctionality");err!=nil {return t,err}
	if t.LocalDCFunctionality,err=root.number("domainControllerFunctionality");err!=nil {return t,err}
	if t.LocalGCReady,err=root.boolean("isGlobalCatalogReady");err!=nil {return t,err}
	if t.LocalSynchronized,err=root.boolean("isSynchronized");err!=nil {return t,err}
	domain,err:=l.base(t.DomainNamingContext,"objectSid","fSMORoleOwner","rIDManagerReference")
	if err!=nil {return t,err}
	if t.DomainSID,err=decodeSID(domain["objectSid"]);err!=nil {return t,err}
	pdc,err:=domain.required("fSMORoleOwner")
	if err!=nil {return t,err}
	rid,err:=domain.required("rIDManagerReference")
	if err!=nil {return t,err}
	t.FSMO=map[string]string{"pdc_emulator":pdc}
	for _,role:=range []struct{name,dn string}{
		{"rid_master",rid},
		{"infrastructure_master","CN=Infrastructure,"+t.DomainNamingContext},
		{"schema_master",schema},
		{"domain_naming_master","CN=Partitions,"+config},
	} {
		a,err:=l.base(role.dn,"fSMORoleOwner")
		if err!=nil {return t,fmt.Errorf("%s: %w",role.name,err)}
		owner,err:=a.required("fSMORoleOwner")
		if err!=nil {return t,err}
		t.FSMO[role.name]=owner
	}
	rows,err:=l.search("CN=Sites,"+config,2,"(objectClass=nTDSDSA)","distinguishedName","options","msDS-isRODC")
	if err!=nil {return t,err}
	if len(rows)==0 {return t,fmt.Errorf("no directory DSA objects")}
	seen:=make(map[string]bool)
	foundLocal:=false
	for _,a:=range rows {
		dn,err:=a.required("distinguishedName")
		if err!=nil {return t,err}
		key:=strings.ToLower(dn)
		if seen[key] {return t,fmt.Errorf("duplicate DSA object")}
		seen[key]=true
		server,err:=parentDN(dn)
		if err!=nil {return t,err}
		site,err:=siteDN(server)
		if err!=nil {return t,err}
		s,err:=l.base(server,"dNSHostName")
		if err!=nil {return t,err}
		dns,err:=s.required("dNSHostName")
		if err!=nil {return t,err}
		// options may be absent: do not infer false from omission.
		opts,err:=a.number("options")
		if err!=nil {return t,err}
		ro,err:=a.boolean("msDS-isRODC")
		if err!=nil {return t,err}
		if strings.EqualFold(dn,localDSA) {
			if !strings.EqualFold(dns,t.DirectoryServer) {return t,fmt.Errorf("local DSA server mismatch")}
			foundLocal=true
		}
		t.Controllers=append(t.Controllers,DirectoryController{DSADN:dn,DNSHostName:dns,SiteDN:site,GlobalCatalogConfigured:opts&1!=0,ReadOnly:ro})
	}
	if !foundLocal {return t,fmt.Errorf("local DSA not in directory inventory")}
	for role,owner:=range t.FSMO {
		if !seen[strings.ToLower(owner)] {return t,fmt.Errorf("FSMO owner for %s absent from directory inventory",role)}
	}
	sort.Slice(t.Controllers,func(i,j int)bool{return t.Controllers[i].DSADN<t.Controllers[j].DSADN})
	t.TopologyState="directory_observed"
	t.PeerHealthState="not_performed"
	return t,nil
}
