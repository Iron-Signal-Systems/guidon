// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"testing"
	"unsafe"
)

func TestShareBufferString(t *testing.T) {
	b:=[4]uint16{'C',':',0,0}
	base:=unsafe.Pointer(&b[0])
	if s,err:=shareBufferString(base,8,&b[0]);err!=nil || s!="C:" {t.Fatalf("%q %v",s,err)}
	if _,err:=shareBufferString(base,4,&b[0]);err==nil {t.Fatal("accepted unterminated string")}
	if _,err:=shareBufferString(base,4,&b[2]);err==nil {t.Fatal("accepted outside buffer")}
	if _,err:=shareBufferString(base,8,nil);err==nil {t.Fatal("accepted null pointer")}
}
