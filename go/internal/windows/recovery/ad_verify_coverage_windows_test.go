// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import "testing"

func TestADCoverageMetadataBounds(t *testing.T){
 var c adCoverageMetadata
 defer c.clear()
 // The collector never retains native file data, even if called with
 // a matching source spelling. Only the fixed logical kinds qualify.
 if err:=c.consume(adManifestEntry{Kind:"file",Source:"snapshot_inventory",Length:8},[]byte("sentinel"));err!=nil{t.Fatal(err)}
 if c.total!=0||len(c.values)!=0{t.Fatal("filesystem bytes retained")}
 e:=adManifestEntry{Kind:"snapshot_inventory",Source:"snapshot_inventory",Length:4}
 if err:=c.consume(e,[]byte("ab"));err!=nil{t.Fatal(err)}
 if err:=c.consume(e,[]byte("cd"));err!=nil{t.Fatal(err)}
 if string(c.values[e.Kind])!="abcd"{t.Fatal("fragment assembly mismatch")}
 if err:=c.consume(e,[]byte("e"));err==nil{t.Fatal("entry overflow accepted")}
 e.Length=adManifestMaxBytes+1
 if err:=c.consume(e,nil);err==nil{t.Fatal("oversized metadata accepted")}
 if _,err:=c.review(adRecoveryManifest{});err==nil{t.Fatal("missing or invalid metadata accepted")}
 c.clear()
 if c.total!=0||c.values!=nil{t.Fatal("metadata buffer retained")}
}
