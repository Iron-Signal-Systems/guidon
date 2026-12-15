// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "bytes"
 "testing"
)

func TestADRestoreTreePreflight(t *testing.T){
 root:=candidateVolume
 rows:=[]adManifestEntry{
  {Kind:"file",Source:root+"Windows\\NTDS\\ntds.dit"},
  {Kind:"directory",Source:root+"Windows\\NTDS"},
  {Kind:"directory",Source:root+"SYSVOL"},
  {Kind:"reparse",Source:root+"SYSVOL\\alias"},
 }
 v,d,s,err:=planADRestoreTree(rows)
 if err!=nil||v!=1||d!=2||s!=2{t.Fatalf("staging tree volumes=%d dirs=%d scaffold=%d err=%v",v,d,s,err)}
 for _,row:=range []adManifestEntry{
  {Kind:"file",Source:root+"SYSVOL\\alias\\child"},
  {Kind:"file",Source:root+"windows\\other"},
  {Kind:"file",Source:root+"Windows"},
  {Kind:"file",Source:root+"NUL.txt"},
 }{
  bad:=append(append([]adManifestEntry(nil),rows...),row)
  if _,_,_,err:=planADRestoreTree(bad);err==nil{t.Fatal("unsafe tree accepted")}
 }
}

func TestADRestoreStreamPreflight(t *testing.T){
 security:=adTestBackupStream(adBackupSecurity,nil,make([]byte,20))
 raw:=append(append([]byte(nil),security...),adTestBackupStream(adBackupData,nil,bytes.Repeat([]byte{3},adBackupBufferBytes+17))...)
 // An unsupported EA is counted and held, not executed or silently skipped.
 unsupported:=append(append([]byte(nil),security...),adTestBackupStream(2,nil,[]byte{1,2,3})...)
 var r adRestoreStreamReview
 defer r.abort()
 for i,b:=range [][]byte{raw,unsupported}{
  e:=adManifestEntry{Kind:"file",Source:[]string{"first","second"}[i],Length:uint64(len(b)),SHA256:digest(b)}
  for off:=0;off<len(b);{
   end:=off+997;if end>len(b){end=len(b)}
   if err:=r.consume(e,b[off:end]);err!=nil{t.Fatal(err)}
   off=end
  }
 }
 if r.writer!=nil||r.objects!=2||r.blocked!=1||r.types[adBackupSecurity]!=2||
  r.types[adBackupData]!=1||r.unsupported[2]!=1{t.Fatalf("incorrect native stream census: %+v",r)}
 // Test an incomplete parser and explicit cancellation. Both must join
 // the parser rather than leak a goroutine or publish partial evidence.
 bad:=raw[:len(raw)-1]
 e:=adManifestEntry{Kind:"file",Source:"truncated",Length:uint64(len(bad)),SHA256:digest(bad)}
 if err:=r.consume(e,bad);err==nil{t.Fatal("truncated stream accepted")}
 r.abort()
 e.Source="cancelled";e.Length=uint64(len(raw));e.SHA256=digest(raw)
 if err:=r.consume(e,raw[:7]);err!=nil{t.Fatal(err)}
 r.abort()
 if r.writer!=nil||r.done!=nil||r.objects!=2{t.Fatal("aborted stream produced evidence")}
}
