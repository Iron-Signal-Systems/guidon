// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"strings"
	"testing"
)

func TestADDestinationProtectedAutoInheritance(t *testing.T){
	want:=adDestinationSDDL("S-1-5-21-1-2-3-1001")
	actual:=strings.Replace(want,"D:P(","D:PAI(",1)
	for _,good:=range []string{want,actual}{
		if !sameADDestinationACL(good,want){t.Fatal("protected root refused")}
	}
	for _,bad:=range []string{
		strings.Replace(actual,"D:PAI(","D:AI(",1),
		strings.Replace(actual,"O:BA","O:SY",1),
		strings.Replace(actual,"0x1201bf","FA",1),
		strings.Replace(actual,"OICI","OICIID",1),
		strings.Replace(actual,"D:PAI(","D:PARAI(",1),
		actual+"(A;;FA;;;WD)",
	}{
		if sameADDestinationACL(bad,want){t.Fatalf("changed custody accepted: %s",bad)}
	}
}
