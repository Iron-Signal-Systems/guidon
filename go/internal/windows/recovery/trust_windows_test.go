// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import "testing"

func TestTrustProfileSID(t *testing.T) {
	sid:="S-1-5-21-1-2-3-1001"
	if err:=canonicalSID(sid);err!=nil {t.Fatal(err)}
	if err:=canonicalSID(sid+")(A;;KA;;;WD)");err==nil {t.Fatal("accepted SDDL injection")}
	if trustSDDL(sid)!="O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;"+sid+")" {t.Fatal("unexpected trust profile")}
}
