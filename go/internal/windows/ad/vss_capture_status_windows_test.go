// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"syscall"
	"testing"
)

func TestADWriterStatusPhaseValidation(t *testing.T){
	instance:=syscall.GUID{Data1:1}
	writer:=syscall.GUID{Data1:2}
	c:=[]adVSSExplicitComponent{{instance:instance,writer:writer}}
	row:=adWriterStatus{Instance:instance,Writer:writer,State:2}
	if err:=validateADWriterStatus(c,[]adWriterStatus{row},"prepared");err!=nil{t.Fatal(err)}
	if err:=validateADWriterStatus(c,[]adWriterStatus{row},"snapshot_created");err==nil{t.Fatal("waiting freeze accepted after snapshot")}
	row.State=5
	if err:=validateADWriterStatus(c,[]adWriterStatus{row},"snapshot_created");err!=nil{t.Fatal(err)}
	row.Failure=0x800423f4
	if err:=validateADWriterStatus(c,[]adWriterStatus{row},"snapshot_created");err==nil{t.Fatal("failed writer accepted")}
	row.Failure=0
	if err:=validateADWriterStatus(c,nil,"snapshot_created");err==nil{t.Fatal("missing writer accepted")}
	if err:=validateADWriterStatus(c,[]adWriterStatus{row,row},"snapshot_created");err==nil{t.Fatal("duplicate writer accepted")}
	row.Instance=syscall.GUID{Data1:3}
	if err:=validateADWriterStatus(c,[]adWriterStatus{row},"snapshot_created");err==nil{t.Fatal("changed writer instance accepted")}
}

func TestADSnapshotMappingValidation(t *testing.T){
	if err:=validateADSnapshotPropABI();err!=nil{t.Fatal(err)}
	set,id,provider:=syscall.GUID{Data1:1},syscall.GUID{Data1:2},syscall.GUID{Data1:3}
	volume:=`\\?\Volume{11111111-1111-4111-8111-111111111111}\`
	m:=adSnapshotMapping{Set:set,Snapshot:id,Provider:provider,Volume:volume,Device:`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7`,Count:1,Created:1,State:vssSnapshotCreated}
	if err:=validateADSnapshotMapping(m,set,id,volume,1);err!=nil{t.Fatal(err)}
	for _,device:=range []string{`C:\`,`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\Windows`,`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy`}{
		bad:=m;bad.Device=device
		if err:=validateADSnapshotMapping(bad,set,id,volume,1);err==nil{t.Fatal("unsafe device accepted")}
	}
	bad:=m;bad.Set=syscall.GUID{Data1:4}
	if err:=validateADSnapshotMapping(bad,set,id,volume,1);err==nil{t.Fatal("wrong set accepted")}
	bad=m;bad.Attributes=0x10
	if err:=validateADSnapshotMapping(bad,set,id,volume,1);err==nil{t.Fatal("no-writers context accepted")}
}
