// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"reflect"
	"testing"
)

func TestCaptureArgs(t *testing.T) {
	got,err:=captureArgs("h:")
	want:=[]string{"start","backup","-backupTarget:H:","-allCritical","-systemState","-vssCopy","-quiet"}
	if err!=nil || !reflect.DeepEqual(got,want) {t.Fatalf("%q %v",got,err)}
	for _,bad:=range []string{"", "H", "H:\\", "\\\\host\\share", "H: -quiet", "1:", "-:", "C:folder"} {
		if _,err:=captureArgs(bad);err==nil {t.Fatalf("accepted %q",bad)}
	}
}

func TestCapacity(t *testing.T) {
	v:=Target{CapacityBytes:100,FreeBytes:80,AvailableBytes:75}
	if err:=validateCapacity(v,75);err!=nil {t.Fatal(err)}
	if err:=validateCapacity(v,76);err==nil {t.Fatal("accepted insufficient free space")}
	if err:=validateCapacity(v,0);err==nil {t.Fatal("accepted zero minimum")}
	v.FreeBytes=101
	if err:=validateCapacity(v,1);err==nil {t.Fatal("accepted inconsistent capacity")}
}

func TestSeparateDisk(t *testing.T) {
	d:=Target{VolumeGUID:"target",DiskNumber:1}
	if err:=checkSeparate(d,[]Target{{VolumeGUID:"source",DiskNumber:0}});err!=nil {t.Fatal(err)}
	for _,s:=range []Target{{VolumeGUID:"source",DiskNumber:1},{VolumeGUID:"TARGET",DiskNumber:2},{DiskNumber:0}} {
		if err:=checkSeparate(d,[]Target{s});err==nil {t.Fatal("accepted unsafe destination")}
	}
	if err:=checkSeparate(d,nil);err==nil {t.Fatal("accepted unknown source inventory")}
}
