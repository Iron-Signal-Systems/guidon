// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIntegrityTree(t *testing.T) {
	root:=t.TempDir()
	if err:=os.WriteFile(filepath.Join(root,"one"),[]byte("abc"),0600);err!=nil {t.Fatal(err)}
	if err:=os.Mkdir(filepath.Join(root,"empty"),0700);err!=nil {t.Fatal(err)}
	a,err:=scanIntegrityTree(root,true)
	if err!=nil {t.Fatal(err)}
	b,err:=scanIntegrityTree(root,false)
	if err!=nil {t.Fatal(err)}
	if len(a)!=3 || !sameIntegrityInventory(a,b) {t.Fatal("unexpected inventory")}
	if a[2].Entry.SHA256!="sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {t.Fatal("incorrect file hash")}
	if err:=os.WriteFile(filepath.Join(root,"one"),[]byte("changed"),0600);err!=nil {t.Fatal(err)}
	b,err=scanIntegrityTree(root,false)
	if err!=nil {t.Fatal(err)}
	if sameIntegrityInventory(a,b) {t.Fatal("changed file accepted")}
}
