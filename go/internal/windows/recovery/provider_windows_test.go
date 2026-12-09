// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"testing"
)

func TestCriticalIDs(t *testing.T) {
	g:=`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`
	b,_:=json.Marshal([]string{g[:48]})
	got,err:=decodeCriticalIDs(b)
	if err!=nil || len(got)!=1 || got[0]!=g {t.Fatalf("%q %v",got,err)}
	for _,ids:=range [][]string{nil,{},{"C:"},{g,g},{g+"folder"}} {
		b,_:=json.Marshal(ids)
		if _,err:=decodeCriticalIDs(b);err==nil {t.Fatalf("accepted %q",ids)}
	}
}
