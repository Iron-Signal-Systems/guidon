// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)
func TestADIngressExactFrame(t *testing.T){
	b:=make([]byte,adIngressHeader)
	copy(b,adIngressMagic)
	copy(b[24:60],"019b0000-0000-7000-8000-000000000001")
	for i:=0;i<4;i++{binary.LittleEndian.PutUint32(b[8+4*i:],1);b=append(b,byte(i+1))}
	r,err:=decodeADIngress(b)
	if err!=nil||len(r.private)!=64||!bytes.Equal(r.approval,[]byte{3}){t.Fatal("valid ingress refused")}
	r.close()
	if len(r.private)!=0{t.Fatal("owned private buffer not cleared")}
	for _,bad:=range [][]byte{b[:len(b)-1],append(append([]byte(nil),b...),0),b[:4]}{
		if _,err:=decodeADIngress(bad);err==nil{t.Fatal("invalid ingress accepted")}
	}
}
