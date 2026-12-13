// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import "testing"

func TestADSCMStates(t *testing.T) {
	for i:=uint32(1);i<=7;i++{if _,err:=adSCMState(i);err!=nil{t.Fatal(err)}}
	if _,err:=adSCMState(0);err==nil{t.Fatal("unknown SCM state accepted")}
	if got,err:=adSCMState(4);err!=nil || got!="running"{t.Fatalf("running state %s %v",got,err)}
}
