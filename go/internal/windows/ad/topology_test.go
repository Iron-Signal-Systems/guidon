// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"testing"
)

func TestSID(t *testing.T) {
	b:=[]byte{1,4,0,0,0,0,0,5,21,0,0,0,1,0,0,0,2,0,0,0,3,0,0,0}
	if got,err:=decodeSID(b);err!=nil || got!="S-1-5-21-1-2-3" {t.Fatalf("%q %v",got,err)}
	for _,bad:=range [][]byte{nil,b[:len(b)-1],append(append([]byte{},b...),0),{2,1,0,0,0,0,0,5,1,0,0,0}} {
		if _,err:=decodeSID(bad);err==nil {t.Fatal("invalid SID accepted")}
	}
}

func TestDirectoryAttributes(t *testing.T) {
	a:=attrs{"level":[]byte("7"),"gc":[]byte("FALSE"),"bad":[]byte("maybe")}
	if n,err:=a.number("level");n!=7 || err!=nil {t.Fatalf("%d %v",n,err)}
	if v,err:=a.boolean("gc");v || err!=nil {t.Fatalf("%v %v",v,err)}
	if _,err:=a.boolean("bad");err==nil {t.Fatal("invalid boolean accepted")}
	if _,err:=a.boolean("missing");err==nil {t.Fatal("missing boolean accepted")}
	if _,err:=a.number("missing");err==nil {t.Fatal("missing number accepted")}
}

func TestParentDN(t *testing.T) {
	dn:="CN=server\\,one,CN=Servers,CN=site,CN=Sites,DC=example,DC=test"
	if got,err:=siteDN(dn);err!=nil || got!="CN=site,CN=Sites,DC=example,DC=test" {t.Fatalf("%q %v",got,err)}
	if _,err:=parentDN("CN=invalid");err==nil {t.Fatal("missing parent accepted")}
	if _,err:=siteDN("CN=server,CN=Other,DC=test");err==nil {t.Fatal("unexpected parent accepted")}
}
