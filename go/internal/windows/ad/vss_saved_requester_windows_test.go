// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon Source Review License,
// Version 1.0, found in the repository root LICENSE file.

package ad

import (
 "testing"
 "unicode/utf16"
)

func TestBoundedNTDSMetadataSample(t *testing.T){
 // A synthetic string tests the diagnostic only, not the actual NTDS
 // expiration format. No parser or expiration decision is made here.
 const sample="synthetic expiration metadata"
 if got:=boundedNTDSMetadataSample(utf16.Encode([]rune(sample)));got!=sample{
  t.Fatalf("printable diagnostic mismatch")
 }
 for _,bad:=range [][]uint16{nil,{0},{'x',10},{0x80},make([]uint16,257)}{
  if boundedNTDSMetadataSample(bad)!=""{t.Fatal("unsafe diagnostic accepted")}
 }
}
