// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/binary"
	"testing"
)

func TestDiskExtent(t *testing.T) {
	var b [32]byte
	binary.LittleEndian.PutUint32(b[:4],1)
	binary.LittleEndian.PutUint32(b[8:12],9)
	binary.LittleEndian.PutUint64(b[24:32],4096)
	if d,e:=decodeExtent(b[:],32);d!=9 || e!=nil {t.Fatalf("%d %v",d,e)}
	if _,e:=decodeExtent(b[:],31);e==nil {t.Fatal("accepted short extent")}
	binary.LittleEndian.PutUint32(b[:4],2)
	if _,e:=decodeExtent(b[:],32);e==nil {t.Fatal("accepted multi extent")}
}
