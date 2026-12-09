// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import "testing"

func TestObservedSubnet(t *testing.T) {
	sites:=map[string]bool{"cn=site,dc=test":true}
	a:=attrs{"name":[]byte("192.0.2.0/24"),"siteObject":[]byte("CN=Site,DC=test")}
	s,err:=observedSubnet(a,sites)
	if err!=nil || s.Prefix!="192.0.2.0/24" || s.SiteDN==nil {t.Fatalf("%+v %v",s,err)}
	delete(a,"siteObject")
	s,err=observedSubnet(a,sites)
	if err!=nil || s.SiteDN!=nil {t.Fatalf("unassigned subnet: %+v %v",s,err)}
	a["siteObject"]=[]byte("CN=Missing,DC=test")
	if _,err:=observedSubnet(a,sites);err==nil {t.Fatal("accepted unknown site")}
	delete(a,"siteObject")
	for _,name:=range []string{"invalid","192.0.2.1/24","192.0.2.0/33"} {
		a["name"]=[]byte(name)
		if _,err:=observedSubnet(a,sites);err==nil {t.Fatalf("accepted %s",name)}
	}
}
