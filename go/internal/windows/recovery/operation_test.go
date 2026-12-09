// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOperationClaim(t *testing.T) {
	dir:=t.TempDir()
	id:="019b0000-0000-7000-8000-000000000001"
	if err:=createOperationClaim(dir,id,[]byte("first"));err!=nil {t.Fatal(err)}
	if err:=createOperationClaim(dir,id,[]byte("second"));err==nil {t.Fatal("reused operation")}
	got,err:=os.ReadFile(filepath.Join(dir,id+".claim"))
	if err!=nil || string(got)!="first" {t.Fatalf("claim changed: %q %v",got,err)}
	if err:=createOperationClaim(dir,"../bad",[]byte("bad"));err==nil {t.Fatal("accepted traversal")}
}
