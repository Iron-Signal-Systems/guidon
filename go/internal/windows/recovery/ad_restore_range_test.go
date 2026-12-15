// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "bytes"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/rsa"
 "crypto/x509"
 "io"
 "testing"
 "time"
)

// The fixture produces real signed, encrypted envelopes using the
// production package writer. It never writes plaintext to disk.
func TestADVerifiedRestoreRanges(t *testing.T){
 key,err:=rsa.GenerateKey(rand.Reader,3072)
 if err!=nil{t.Fatal(err)}
 der,err:=x509.MarshalPKIXPublicKey(&key.PublicKey)
 if err!=nil{t.Fatal(err)}
 pub,priv,err:=ed25519.GenerateKey(rand.Reader)
 if err!=nil{t.Fatal(err)}
 m:=testADRecoveryManifest()
 m.Entries=nil;m.DataBytes=0;m.DataSHA256=""
 var data,manifest bytes.Buffer
 w,err:=newADPackageWriter(&data,m,der,digest(der),4<<20)
 if err!=nil{t.Fatal(err)}
 // Entries start and finish inside frames, across frame boundaries,
 // and in the short final frame. Read them in reverse order.
 contents:=[][]byte{
  bytes.Repeat([]byte{0x11},adEnvelopeChunk-9),
  bytes.Repeat([]byte{0x22},adEnvelopeChunk+31),
  bytes.Repeat([]byte{0x33},97),
 }
 for i,b:=range contents{
  source:=testADRecoveryManifest().Entries[0].Source+string(rune('a'+i))
  err:=w.add("file",source,func(dst io.Writer)(adManifestEntry,error){
   return adManifestEntry{Kind:"file",Source:source,FileID:uint64(i+1),LinkCount:1,Attributes:32,Declarations:[]uint32{0}},adEnvelopeWrite(dst,b)
  })
  if err!=nil{t.Fatal(err)}
 }
 now:=time.Date(2026,12,13,16,0,0,0,time.UTC)
 receipt,sig,err:=w.finish(&manifest,priv,digest(pub),digest([]byte("job pin")),digest([]byte("approval pin")),"019b0000-0000-7000-8000-000000000002",now)
 if err!=nil{t.Fatal(err)}
 open:=func(d []byte)(*adVerifiedRestoreRanges,error){
  return openADVerifiedRestoreRanges(bytes.NewReader(d),bytes.NewReader(manifest.Bytes()),int64(len(d)),int64(manifest.Len()),receipt,sig,pub,digest(pub),digest(receipt),key,now,nil)
 }
 s,err:=open(data.Bytes())
 if err!=nil{t.Fatal(err)}
 defer s.close()
 for _,i:=range []int{2,0,1,0}{
  r,err:=s.open(s.manifest.Entries[i])
  if err!=nil{t.Fatal(err)}
  got,err:=io.ReadAll(r)
  if err!=nil{t.Fatal(err)}
  if err:=r.Close();err!=nil{t.Fatal(err)}
  if !bytes.Equal(got,contents[i]){t.Fatalf("range %d mismatch",i)}
 }
 wrong:=s.manifest.Entries[0];wrong.Offset++
 if _,err:=s.open(wrong);err==nil{t.Fatal("altered range accepted")}
 wrong=s.manifest.Entries[0];wrong.Declarations=[]uint32{1}
 if _,err:=s.open(wrong);err==nil{t.Fatal("altered metadata accepted")}
 r,err:=s.open(s.manifest.Entries[0])
 if err!=nil{t.Fatal(err)}
 if _,err:=r.Read(make([]byte,1));err!=nil{t.Fatal(err)}
 if err:=r.Close();err==nil{t.Fatal("incomplete range accepted")}
 bad:=append([]byte(nil),data.Bytes()...)
 bad[len(bad)-1]^=1
 if _,err:=open(bad);err==nil{t.Fatal("tampered terminal accepted")}
 // Test post-verification mutation defensively, even though production
 // callers must hold immutable ciphertext handles throughout the session.
 copyData:=append([]byte(nil),data.Bytes()...)
 changed,err:=open(copyData)
 if err!=nil{t.Fatal(err)}
 defer changed.close()
 copyData[int(changed.header.bytes)+4]^=1
 r,err=changed.open(changed.manifest.Entries[0])
 if err!=nil{t.Fatal(err)}
 if n,err:=r.Read(make([]byte,1));err==nil||n!=0{t.Fatal("mutated frame exposed plaintext")}
 if err:=r.Close();err==nil{t.Fatal("failed frame accepted on close")}
 s.close()
 if _,err:=s.open(wrong);err==nil{t.Fatal("closed session reused")}
}
