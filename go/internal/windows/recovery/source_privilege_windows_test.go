// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"unsafe"
)

func TestMetadataPrivilegeNativeLayout(t *testing.T) {
	var p metadataPrivilege
	if unsafe.Sizeof(p)!=16 || unsafe.Offsetof(p.Entry)!=4 || unsafe.Offsetof(p.Entry.Attributes)!=8 {
		t.Fatal("invalid TOKEN_PRIVILEGES layout")
	}
}
