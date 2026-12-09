// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"strings"
	"testing"
)

func TestProtectedAllowDACL(t *testing.T) {
	sid:="S-1-5-21-1-2-3-1001"
	expected:="O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;;CCLCSWRC;;;"+sid+")(A;CIIO;CCDCLCSWRPRC;;;"+sid+")(A;CIIO;RC;;;OW)"
	actual:="O:BAD:P(A;CIIO;RC;;;OW)(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CIIO;CCDCLCSWRPRC;;;"+sid+")(A;;CCLCSWRC;;;"+sid+")"
	if !sameProtectedAllowDACL(actual,expected) {t.Fatal("reordered identical allow ACL rejected")}
	for _,bad:=range []string{
		strings.Replace(actual,"O:BA","O:SY",1),
		strings.Replace(actual,"D:P","D:",1),
		strings.Replace(actual,"D:P","D:PAI",1),
		strings.Replace(actual,"(A;CIIO;RC;;;OW)","",1),
		actual+"(A;;KR;;;WD)",
		actual+"(A;;CCLCSWRC;;;"+sid+")",
		strings.Replace(actual,"(A;CI;KA;;;SY)","(D;CI;KA;;;SY)",1),
		strings.Replace(actual,"(A;CI;KA;;;SY)","(XA;CI;KA;;;SY)",1),
		strings.Replace(actual,"(A;CI;KA;;;SY)","(A;CIID;KA;;;SY)",1),
		strings.Replace(actual,"CCLCSWRC","KA",1),
		strings.Replace(actual,"CIIO;CCDCLCSWRPRC","CI;CCDCLCSWRPRC",1),
		strings.Replace(actual,sid,"S-1-5-21-1-2-3-1002",1),
		"O:BAD:P",
		actual+"garbage",
	} {
		if sameProtectedAllowDACL(bad,expected) {t.Fatalf("accepted altered ACL: %s",bad)}
	}
}
