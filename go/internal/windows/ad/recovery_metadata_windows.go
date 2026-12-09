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

// DiscoverRecoveryMetadata observes the local single-domain forest configuration.
// It does not collect secrets, write AD, create backups or certify health.
func DiscoverRecoveryMetadata() (RecoveryMetadata,error) {
	var m RecoveryMetadata
	t,err:=DiscoverTopology()
	if err!=nil {return m,fmt.Errorf("AD topology: %w",err)}
	if !strings.EqualFold(t.DomainNamingContext,t.ForestRootNamingContext) {
		return m,fmt.Errorf("initial metadata profile requires forest-root domain")
	}
	l,err:=openLDAP(t.DirectoryServer)
	if err!=nil {return m,fmt.Errorf("recovery metadata LDAP bind: %w",err)}
	defer l.close()
	root,err:=l.base("","dnsHostName","defaultNamingContext","configurationNamingContext","dsServiceName")
	if err!=nil {return m,err}
	server,err:=root.required("dnsHostName")
	if err!=nil || !strings.EqualFold(server,t.DirectoryServer) {return m,fmt.Errorf("metadata LDAP server mismatch")}
	domain,err:=root.required("defaultNamingContext")
	if err!=nil || !strings.EqualFold(domain,t.DomainNamingContext) {return m,fmt.Errorf("metadata LDAP domain mismatch")}
	config,err:=root.required("configurationNamingContext")
	if err!=nil {return m,err}
	dsa,err:=root.required("dsServiceName")
	if err!=nil {return m,err}
	m.Topology=t
	m.ObservedUTC=time.Now().UTC()
	m.Sites=[]string{}
	m.Subnets=[]Subnet{}
	m.DirectoryDNSZones=[]DirectoryDNSZone{}
	m.DNSPartitionsExamined=[]string{}
	m.GroupPolicies=[]NamedDirectoryObject{}
	m.ManagedAccounts=[]ManagedAccount{}
	m.Shares=[]Share{}
	m.ObjectCounts=map[string]int{}
	m.NTDSPaths=map[string]RegistryPath{}
	rows,err:=l.search("CN=Sites,"+config,1,"(objectClass=site)","distinguishedName")
	if err!=nil {return m,fmt.Errorf("sites: %w",err)}
	sites:=map[string]bool{}
	for _,a:=range rows {
		dn,err:=a.required("distinguishedName")
		if err!=nil {return m,err}
		key:=strings.ToLower(dn)
		if sites[key] {return m,fmt.Errorf("duplicate site")}
		sites[key]=true
		m.Sites=append(m.Sites,dn)
	}
	if len(m.Sites)==0 {return m,fmt.Errorf("no AD sites observed")}
	for _,dc:=range t.Controllers {
		if !sites[strings.ToLower(dc.SiteDN)] {return m,fmt.Errorf("DC references unobserved site")}
	}
	rows,err=l.search("CN=Subnets,CN=Sites,"+config,1,"(objectClass=subnet)","name","siteObject")
	if err!=nil {return m,fmt.Errorf("subnets: %w",err)}
	for _,a:=range rows {
		s,err:=observedSubnet(a,sites)
		if err!=nil {return m,err}
		m.Subnets=append(m.Subnets,s)
	}
	// Cross-references identify the domain naming contexts. Reject any
	// additional domain rather than mislabeling a multi-domain forest.
	refs,err:=l.search("CN=Partitions,"+config,1,"(objectClass=crossRef)","nCName","systemFlags")
	if err!=nil {return m,fmt.Errorf("partition references: %w",err)}
	partitions:=[]string{domain}
	foundDomain:=false
	dnsDefault:=map[string]string{
		strings.ToLower("DC=DomainDnsZones,"+domain):"DC=DomainDnsZones,"+domain,
		strings.ToLower("DC=ForestDnsZones,"+domain):"DC=ForestDnsZones,"+domain,
	}
	seenDNS:=map[string]bool{}
	for _,a:=range refs {
		nc,err:=a.required("nCName")
		if err!=nil {return m,err}
		flags,err:=a.number("systemFlags")
		if err!=nil {return m,err}
		// FLAG_CR_NTDS_DOMAIN = 0x2.
		if flags&2!=0 {
			if !strings.EqualFold(nc,domain) {return m,fmt.Errorf("additional domain outside initial profile")}
			foundDomain=true
		}
		key:=strings.ToLower(nc)
		if known,ok:=dnsDefault[key];ok && !seenDNS[key] {
			partitions=append(partitions,known)
			seenDNS[key]=true
		}
	}
	if !foundDomain {return m,fmt.Errorf("local domain cross-reference absent")}
	// Search known directory partitions, not DNS server runtime state.
	for _,nc:=range partitions {
		zones,err:=l.search(nc,2,"(objectClass=dnsZone)","name","distinguishedName")
		if err!=nil {return m,fmt.Errorf("directory DNS partition %s: %w",nc,err)}
		m.DNSPartitionsExamined=append(m.DNSPartitionsExamined,nc)
		for _,a:=range zones {
			name,err:=a.required("name")
			if err!=nil {return m,err}
			dn,err:=a.required("distinguishedName")
			if err!=nil {return m,err}
			m.DirectoryDNSZones=append(m.DirectoryDNSZones,DirectoryDNSZone{Name:name,DN:dn,NamingContext:nc})
		}
	}
	for _,q:=range []struct{name,filter string}{
		{"users","(&(objectCategory=person)(objectClass=user))"},
		{"computers","(objectCategory=computer)"},
		{"groups","(objectCategory=group)"},
		{"organizational_units","(objectClass=organizationalUnit)"},
	} {
		a,err:=l.search(domain,2,q.filter,"distinguishedName")
		if err!=nil {return m,fmt.Errorf("count %s: %w",q.name,err)}
		for _,row:=range a {
			if _,err:=row.required("distinguishedName");err!=nil {return m,err}
		}
		m.ObjectCounts[q.name]=len(a)
	}
	gpos,err:=l.search("CN=Policies,CN=System,"+domain,1,"(objectClass=groupPolicyContainer)","distinguishedName","displayName")
	if err!=nil {return m,fmt.Errorf("group policies: %w",err)}
	for _,a:=range gpos {
		dn,err:=a.required("distinguishedName")
		if err!=nil {return m,err}
		name,err:=a.required("displayName")
		if err!=nil {return m,err}
		m.GroupPolicies=append(m.GroupPolicies,NamedDirectoryObject{DN:dn,Name:name})
	}
	m.ObjectCounts["group_policies"]=len(m.GroupPolicies)
	for _,q:=range []struct{kind,filter string}{
		{"group_managed","(objectClass=msDS-GroupManagedServiceAccount)"},
		{"standalone_managed","(&(objectClass=msDS-ManagedServiceAccount)(!(objectClass=msDS-GroupManagedServiceAccount)))"},
	} {
		a,err:=l.search(domain,2,q.filter,"distinguishedName","sAMAccountName")
		if err!=nil {return m,fmt.Errorf("managed accounts: %w",err)}
		for _,row:=range a {
			dn,err:=row.required("distinguishedName")
			if err!=nil {return m,err}
			name,err:=row.required("sAMAccountName")
			if err!=nil {return m,err}
			m.ManagedAccounts=append(m.ManagedAccounts,ManagedAccount{DN:dn,SAMAccountName:name,Kind:q.kind})
		}
		m.ObjectCounts[q.kind+"_service_accounts"]=len(a)
	}
	serverDN,err:=parentDN(dsa)
	if err!=nil {return m,err}
	srv,err:=l.base(serverDN,"serverReference")
	if err!=nil {return m,err}
	computer,err:=srv.required("serverReference")
	if err!=nil {return m,err}
	subDN:="CN=SYSVOL Subscription,CN=Domain System Volume,CN=DFSR-LocalSettings,"+computer
	sub,err:=l.base(subDN,"msDFSR-Enabled","msDFSR-RootPath")
	if err!=nil {return m,fmt.Errorf("DFSR SYSVOL subscription: %w",err)}
	enabled,err:=sub.boolean("msDFSR-Enabled")
	if err!=nil {return m,err}
	path,err:=sub.required("msDFSR-RootPath")
	if err!=nil {return m,err}
	m.SYSVOLSubscription=SYSVOLSubscription{DN:subDN,Enabled:enabled,RootPath:path}
	for _,name:=range []string{"SYSVOL","NETLOGON"} {
		s,err:=localShare(name)
		if err!=nil {return m,fmt.Errorf("local share %s: %w",name,err)}
		m.Shares=append(m.Shares,s)
	}
	for _,name:=range []string{"DSA Database file","Database log files path","DSA Working Directory"} {
		p,err:=ntdsRegistryPath(name)
		if err!=nil {return m,fmt.Errorf("NTDS configuration %s: %w",name,err)}
		m.NTDSPaths[name]=p
	}
	sort.Strings(m.Sites)
	sort.Strings(m.DNSPartitionsExamined)
	sort.Slice(m.Subnets,func(i,j int)bool{return m.Subnets[i].Prefix<m.Subnets[j].Prefix})
	sort.Slice(m.DirectoryDNSZones,func(i,j int)bool{return m.DirectoryDNSZones[i].DN<m.DirectoryDNSZones[j].DN})
	sort.Slice(m.GroupPolicies,func(i,j int)bool{return m.GroupPolicies[i].DN<m.GroupPolicies[j].DN})
	sort.Slice(m.ManagedAccounts,func(i,j int)bool{return m.ManagedAccounts[i].DN<m.ManagedAccounts[j].DN})
	m.HealthState="not_performed"
	m.CriticalVolumeState="not_observed"
	return m,nil
}
