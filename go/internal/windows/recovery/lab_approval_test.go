// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"strings"
	"testing"
)

func TestLabCaptureApproval(t *testing.T) {
	a:=LabCaptureApproval{"01a25d07-e7ec-712e-81ba-735e00783e54","sha256:"+strings.Repeat("a",64),"sha256:"+strings.Repeat("b",64)}
	if err:=a.matchValues(a.OperationID,a.PolicySHA256,a.AuthorityPin);err!=nil {t.Fatal(err)}
	for _,b:=range []LabCaptureApproval{
		{},
		{"01a25d07-e7ec-712e-81ba-735e00783e55",a.PolicySHA256,a.AuthorityPin},
		{a.OperationID,a.AuthorityPin,a.AuthorityPin},
		{a.OperationID,a.PolicySHA256,a.PolicySHA256},
	} {
		if err:=b.matchValues(a.OperationID,a.PolicySHA256,a.AuthorityPin);err==nil {t.Fatal("accepted absent or mismatched approval")}
	}
}
