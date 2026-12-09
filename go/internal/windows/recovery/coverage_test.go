// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import "testing"

func TestRequiredVolumeUnion(t *testing.T) {
	a:=`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`
	b:=`\\?\Volume{11234567-89ab-cdef-0123-456789abcdef}\`
	c:=`\\?\Volume{21234567-89ab-cdef-0123-456789abcdef}\`
	d:=`\\?\Volume{31234567-89ab-cdef-0123-456789abcdef}\`
	dest:=Target{VolumeGUID:d,DiskNumber:9}
	ad:=[]Target{{VolumeGUID:a,DiskNumber:0},{VolumeGUID:b,DiskNumber:2}}
	critical:=[]Target{{VolumeGUID:a,DiskNumber:0},{VolumeGUID:c,DiskNumber:1}}
	r,err:=unionRequired(dest,ad,critical)
	if err!=nil || len(r)!=3 || !r[0].ADSource || !r[0].ProviderCritical || !r[1].ADSource || r[1].ProviderCritical || !r[2].ProviderCritical {t.Fatalf("%+v %v",r,err)}
	for _,bad:=range [][]Target{nil,{{VolumeGUID:d,DiskNumber:9}},{{VolumeGUID:c,DiskNumber:9}},{{VolumeGUID:a,DiskNumber:3}}} {
		if _,err:=unionRequired(dest,ad,bad);err==nil {t.Fatal("accepted unsafe provider inventory")}
	}
	cov,err:=compareCatalogVolumes(r,[]string{c,a,b})
	if err!=nil || cov.State!="volume_set_matches" {t.Fatalf("%+v %v",cov,err)}
	cov,err=compareCatalogVolumes(r,[]string{a,c,d})
	if err!=nil || cov.State!="mismatch" || len(cov.Missing)!=1 || cov.Missing[0]!=b || len(cov.Unexpected)!=1 {t.Fatalf("%+v %v",cov,err)}
	if _,err:=compareCatalogVolumes(r,[]string{a,a,b,c});err==nil {t.Fatal("accepted duplicate catalog volume")}
}
