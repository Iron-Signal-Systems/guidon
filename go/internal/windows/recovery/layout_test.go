// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/binary"
	"testing"
)

func TestLayoutGUID(t *testing.T) {
	b:=[]byte{0xa2,0xa0,0xd0,0xeb,0xe5,0xb9,0x33,0x44,0x87,0xc0,0x68,0xb6,0xb7,0x26,0x99,0xc7}
	if got:=layoutGUID(b);got!=basicDataGUID {t.Fatal(got)}
}

func TestMBRLayout(t *testing.T) {
	b:=make([]byte,layoutHeaderBytes+partitionEntryBytes)
	binary.LittleEndian.PutUint32(b[4:8],1)
	p:=b[layoutHeaderBytes:]
	binary.LittleEndian.PutUint64(p[8:16],1048576)
	binary.LittleEndian.PutUint64(p[16:24],524288000)
	binary.LittleEndian.PutUint32(p[24:28],1)
	p[32]=7
	p[33]=1
	l,err:=decodeLayout(0,b)
	if err!=nil || len(l.Partitions)!=1 || !l.Partitions[0].Active || l.Style!="MBR" {t.Fatalf("%+v %v",l,err)}
	if _,err:=decodeLayout(0,b[:len(b)-1]);err==nil {t.Fatal("accepted truncated layout")}
	binary.LittleEndian.PutUint32(b[4:8],257)
	if _,err:=decodeLayout(0,b);err==nil {t.Fatal("accepted excessive partition count")}
}

func TestDestinationLayout(t *testing.T) {
	id:="12345678-1234-1234-1234-123456789abc"
	l:=DiskLayout{Style:"GPT",DiskID:id,Partitions:[]Partition{
		{Number:1,Offset:1048576,Length:16777216,TypeID:reservedGUID,PartitionID:id},
		{Number:2,Offset:17825792,Length:104857600,TypeID:basicDataGUID,PartitionID:"abcdef01-1234-1234-1234-123456789abc"},
	}}
	if err:=validateDestinationLayout(l,17825792,104857600);err!=nil {t.Fatal(err)}
	if err:=validateDestinationLayout(l,17825792,1);err==nil {t.Fatal("accepted different volume extent")}
	l.Partitions[0].TypeID=efiGUID
	if err:=validateDestinationLayout(l,17825792,104857600);err==nil {t.Fatal("accepted EFI partition")}
	l.Partitions[0].TypeID=reservedGUID
	l.Partitions[0].Length=17825792
	if err:=validateDestinationLayout(l,17825792,104857600);err==nil {t.Fatal("accepted overlap")}
}
