// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "crypto/ed25519"
 "crypto/rsa"
 "encoding/binary"
 "fmt"
 "io"
 "reflect"
 "time"
)

// A verified package permits bounded, out-of-order reads of exact
// authenticated manifest ranges. Its caller MUST retain immutable
// ciphertext custody for the session (e.g. Windows held read handles).
// No destination path, plaintext spool or recovery privilege is exposed.
type adVerifiedRestoreRanges struct {
 data io.ReaderAt
 header adEnvelopeReadHeader
 manifest adRecoveryManifest
 entries map[string]adManifestEntry
 closed bool
}

// Authenticate both complete envelopes, terminal frames, signed receipt,
// binding and every object digest BEFORE returning a readable session.
// The optional observer is for bounded read-only preflight metadata.
func openADVerifiedRestoreRanges(data,manifest io.ReaderAt,dataBytes,manifestBytes int64,receipt,sig []byte,producer ed25519.PublicKey,producerPin,expectedReceipt string,recipient *rsa.PrivateKey,now time.Time,observe func(adManifestEntry,[]byte)error)(*adVerifiedRestoreRanges,error){
 if data==nil||manifest==nil||dataBytes<=0||manifestBytes<=0{return nil,fmt.Errorf("invalid encrypted restore source")}
 r,err:=verifyADPackageReceipt(receipt,sig,producer,producerPin,expectedReceipt,now)
 if err!=nil{return nil,err}
 if uint64(dataBytes)!=r.DataCipherBytes||uint64(manifestBytes)!=r.ManifestCipherBytes{return nil,fmt.Errorf("restore envelope size mismatch")}
 var m adRecoveryManifest
 _,err=verifyADPackageWithMetadata(io.NewSectionReader(data,0,dataBytes),io.NewSectionReader(manifest,0,manifestBytes),receipt,sig,producer,producerPin,expectedReceipt,recipient,now,observe,func(v adRecoveryManifest)error{m=v;return nil})
 if err!=nil{return nil,err}
 binding,err:=adPackageEnvelopeBinding(r.BindingSHA256,"data")
 if err!=nil{return nil,err}
 h,err:=readADEnvelopeHeader(io.NewSectionReader(data,0,dataBytes),recipient,r.RecipientPin,binding)
 if err!=nil{return nil,err}
 // The accepted envelope format has full-size frames followed by at
 // most one short data frame and a mandatory empty terminal frame.
 frames:=(m.DataBytes+adEnvelopeChunk-1)/adEnvelopeChunk
 expected:=uint64(h.bytes)+m.DataBytes+(frames+1)*uint64(4+h.aead.Overhead())
 if expected!=uint64(dataBytes){return nil,fmt.Errorf("restore envelope frame accounting mismatch")}
 s:=&adVerifiedRestoreRanges{data:data,header:h,manifest:m,entries:make(map[string]adManifestEntry,len(m.Entries))}
 for _,e:=range m.Entries{s.entries[e.Source]=e}
 return s,nil
}

// Close releases references to decrypted manifest and cipher state.
// Go cannot guarantee erasure of expanded cipher keys or runtime copies.
// No concurrent Open/Read/Close calls are supported.
func(s *adVerifiedRestoreRanges)close(){
 s.closed=true;s.data=nil;s.header=adEnvelopeReadHeader{};s.entries=nil;s.manifest=adRecoveryManifest{}
}

func(s *adVerifiedRestoreRanges)open(e adManifestEntry)(io.ReadCloser,error){
 if s==nil||s.closed{return nil,fmt.Errorf("verified restore session closed")}
 actual,ok:=s.entries[e.Source]
 if !ok||!reflect.DeepEqual(actual,e){return nil,fmt.Errorf("restore range differs from verified manifest")}
 return &adRestoreRangeReader{s:s,e:actual,pos:actual.Offset,buffer:make([]byte,adEnvelopeChunk+s.header.aead.Overhead()),evidence:newADByteEvidence()},nil
}

type adRestoreRangeReader struct{
 s *adVerifiedRestoreRanges
 e adManifestEntry
 pos uint64
 buffer []byte
 plain []byte
 frame uint64
 loaded,closed,failed bool
 evidence *adByteEvidence
}

// Decrypt only the frame covering the next requested byte. The frame
// nonce and AAD include its sequence and length; neighboring object
// bytes are never returned. Each reader holds at most one frame.
func(r *adRestoreRangeReader)load(index uint64)error{
 h:=r.s.header
 start:=index*adEnvelopeChunk
 if start>=r.s.manifest.DataBytes{return fmt.Errorf("restore frame outside data stream")}
 length:=min(uint64(adEnvelopeChunk),r.s.manifest.DataBytes-start)
 offset:=h.bytes+int64(index)*int64(4+adEnvelopeChunk+h.aead.Overhead())
 var size [4]byte
 if _,err:=io.ReadFull(io.NewSectionReader(r.s.data,offset,4),size[:]);err!=nil{return err}
 if uint64(binary.BigEndian.Uint32(size[:]))!=length{return fmt.Errorf("restore frame length mismatch")}
 clear(r.buffer)
 ciphertext:=r.buffer[:int(length)+h.aead.Overhead()]
 if _,err:=io.ReadFull(io.NewSectionReader(r.s.data,offset+4,int64(len(ciphertext))),ciphertext);err!=nil{return err}
 nonce,aad:=adEnvelopeFrame(h.headerHash,h.prefix,index,uint32(length))
 p,err:=h.aead.Open(ciphertext[:0],nonce[:],ciphertext,aad[:])
 if err!=nil{return fmt.Errorf("restore frame authentication failed: %w",err)}
 r.plain=p;r.frame=index;r.loaded=true
 return nil
}

func(r *adRestoreRangeReader)Read(p []byte)(int,error){
 if r.closed||r.failed||r.s.closed{return 0,fmt.Errorf("restore range unavailable")}
 if len(p)==0{return 0,nil}
 end:=r.e.Offset+r.e.Length
 if r.pos==end{return 0,io.EOF}
 index:=r.pos/adEnvelopeChunk
 if !r.loaded||r.frame!=index{
  if err:=r.load(index);err!=nil{r.failed=true;clear(r.buffer);return 0,err}
 }
 off:=int(r.pos%adEnvelopeChunk)
 n:=min(len(p),len(r.plain)-off,int(min(end-r.pos,uint64(adEnvelopeChunk))))
 // Hash before handing bytes to the caller. Refuse the final slice if
 // the exact range digest differs, and poison any partial reconstruction.
 piece:=r.plain[off:off+n]
 if _,err:=r.evidence.Write(piece);err!=nil{r.failed=true;return 0,err}
 if r.pos+uint64(n)==end&&r.evidence.digest()!=r.e.SHA256{
  r.failed=true;clear(r.buffer);return 0,fmt.Errorf("restore object digest mismatch")
 }
 copy(p,piece);r.pos+=uint64(n)
 return n,nil
}

func(r *adRestoreRangeReader)Close()error{
 if r.closed{return fmt.Errorf("restore range already closed")}
 r.closed=true;clear(r.buffer);r.buffer=nil;r.plain=nil
 if r.failed||r.pos!=r.e.Offset+r.e.Length{return fmt.Errorf("restore range incomplete or failed")}
 return nil
}
