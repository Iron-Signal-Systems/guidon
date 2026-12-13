// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import "testing"

func TestADNativeGUIDRoundTrip(t *testing.T){
	const s="b2014c9e-8711-4c5c-a5a9-3cf384484757"
	g,err:=parseADNativeGUID(s)
	if err!=nil||vssGUID(g)!=s{t.Fatalf("GUID %v %v",g,err)}
	for _,s:=range []string{"","00000000-0000-0000-0000-000000000000","B2014c9e-8711-4c5c-a5a9-3cf384484757"}{
		if _,err:=parseADNativeGUID(s);err==nil{t.Fatalf("invalid GUID accepted %q",s)}
	}
}

func TestADSnapshotVolumeValidation(t *testing.T){
	v:=`\\?\Volume{11111111-1111-4111-8111-111111111111}\`
	if err:=validateADSnapshotVolumes([]string{v});err!=nil{t.Fatal(err)}
	for _,bad:=range [][]string{nil,{v,v},{`C:\`},{v+"path"}}{
		if err:=validateADSnapshotVolumes(bad);err==nil{t.Fatalf("invalid volumes accepted %v",bad)}
	}
}

func TestADCopyRequesterRejectsOutOfOrder(t *testing.T){
	r:=&adCopyRequester{stage:"metadata_ready"}
	if err:=r.prepare();err==nil{t.Fatal("prepare before set")}
	if err:=r.snapshot();err==nil{t.Fatal("snapshot before prepare")}
	if err:=r.startSnapshotSet(nil);err==nil{t.Fatal("start before selection")}
}
