// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"os"
	"path/filepath"
	"testing"
)

func testADPreviewNativeWildcard(t *testing.T) {
	dir:=t.TempDir()
	for _,name:=range []string{"one.dit","two.dit","other.txt"} {
		if err:=os.WriteFile(filepath.Join(dir,name),[]byte("test"),0600);err!=nil{t.Fatal(err)}
	}
	final,_,err:=resolveSource(dir)
	if err!=nil{t.Fatal(err)}
	rows,err:=readADPreviewDirectory(final,"*.dit",10)
	if err!=nil || len(rows)!=2 {t.Fatalf("native wildcard: %+v %v",rows,err)}
	for _,row:=range rows {
		if row.Name!="one.dit" && row.Name!="two.dit"{t.Fatalf("unexpected match: %+v",row)}
	}
	if _,err:=readADPreviewDirectory(final,"*",1);err==nil{t.Fatal("native directory budget exceeded without error")}
	rows,err=readADPreviewDirectory(final,"no-match-*.xyz",10)
	if err!=nil || len(rows)!=0{t.Fatalf("empty native query: %+v %v",rows,err)}
}
