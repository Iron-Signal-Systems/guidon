// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"strings"
	"testing"
)

func TestOwnershipDiagnostic(t *testing.T) {
	var b boundedOutput
	if got:=ownershipDiagnostic(&b);got!="no provider stderr" {t.Fatal(got)}
	_,_=b.Write([]byte("Missing job property: StartTime\r\n"))
	if got:=ownershipDiagnostic(&b);got!="Missing job property: StartTime" {t.Fatal(got)}
	_,_=b.Write([]byte(strings.Repeat("x",5000)))
	if got:=ownershipDiagnostic(&b);len(got)>4200 || !strings.HasSuffix(got,"[diagnostic truncated]") {t.Fatal("diagnostic bound failed")}
}
