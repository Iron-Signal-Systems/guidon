// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func TestScopeDigest(t *testing.T) {
	a:=`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`
	b:=`\\?\Volume{11234567-89ab-cdef-0123-456789abcdef}\`
	d:=`\\?\Volume{21234567-89ab-cdef-0123-456789abcdef}\`
	id:="12345678-1234-1234-1234-123456789abc"
	dest:=Target{VolumeGUID:d,DiskNumber:9,FreeBytes:200}
	dl:=DiskLayout{DiskNumber:9,DiskID:id,Style:"GPT"}
	src:=[]DiskLayout{{DiskNumber:0,DiskID:"12345678",Style:"MBR",Partitions:[]Partition{{Number:1}}}}
	p:=[]SourceComponent{{Component:"ntds",ConfiguredPath:`D:\ntds.dit`,ResolvedPath:a+"ntds.dit",VolumeGUID:a,DiskNumber:0},{Component:"sysvol",ConfiguredPath:`E:\sysvol`,ResolvedPath:b+"sysvol",VolumeGUID:b,DiskNumber:0}}
	v:=[]RequiredVolume{{VolumeGUID:a,DiskNumber:0,ADSource:true},{VolumeGUID:b,DiskNumber:0,ADSource:true,ProviderCritical:true}}
	first,err:=scopeDigest(id,dest,dl,src,p,v)
	if err!=nil {t.Fatal(err)}
	dest.FreeBytes--
	p[0],p[1]=p[1],p[0]
	v[0],v[1]=v[1],v[0]
	second,err:=scopeDigest(id,dest,dl,src,p,v)
	if err!=nil || first!=second {t.Fatalf("scope not stable: %s %s %v",first,second,err)}
	p[0].ConfiguredPath=`F:\sysvol`
	third,err:=scopeDigest(id,dest,dl,src,p,v)
	if err!=nil || third==first {t.Fatal("changed path not bound")}
	v[0].DiskNumber=9
	if _,err:=scopeDigest(id,dest,dl,src,p,v);err==nil {t.Fatal("accepted destination overlap")}
}

func TestPinRefusal(t *testing.T) {
	key,_,err:=ed25519.GenerateKey(nil)
	if err!=nil {t.Fatal(err)}
	for _,pin:=range []string{"",digest([]byte("wrong"))} {
		if _,err:=VerifyPinnedProposedPolicy(nil,nil,key,pin,time.Now());err==nil || err.Error()!="capture authority pin mismatch" {t.Fatal("pin not enforced")}
	}
}
