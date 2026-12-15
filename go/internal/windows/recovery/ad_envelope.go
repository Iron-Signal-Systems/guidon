// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
)

const (
	adEnvelopeMagic="GADENC01"
	adEnvelopeProfile="local-ad-aes256gcm-rsa-oaep-sha256-v1-draft"
	adEnvelopeChunk=256*1024
	adEnvelopeMaxBytes=uint64(1)<<40
	adEnvelopeHeaderBytes=78 // magic, binding, recipient pin, nonce prefix, wrapped length
)

type adEnvelopeEvidence struct{
	Profile string
	RecipientPin string
	BindingSHA256 string
	PlaintextSHA256 string
	PlaintextBytes uint64
	State string
}

// Separate recovery recipient: only public material belongs on the capture
// host. A private key is supplied independently to the verification path.
// This draft does not provision keys or claim regulated-module compliance.
func adEnvelopeRecipient(der []byte,pin string)(*rsa.PublicKey,error){
	if len(der)==0||len(der)>4096||!validDigest(pin)||digest(der)!=pin{return nil,fmt.Errorf("recovery recipient pin mismatch")}
	k,err:=x509.ParsePKIXPublicKey(der)
	if err!=nil{return nil,err}
	pub,ok:=k.(*rsa.PublicKey)
	if !ok||pub.N==nil||pub.N.BitLen()<3072||pub.N.BitLen()>4096||pub.E!=65537{return nil,fmt.Errorf("unsupported recovery recipient key")}
	canonical,err:=x509.MarshalPKIXPublicKey(pub)
	if err!=nil||!bytes.Equal(canonical,der){return nil,fmt.Errorf("noncanonical recovery recipient key")}
	return pub,nil
}

func adEnvelopeDigestBytes(s string)([]byte,error){
	if !validDigest(s){return nil,fmt.Errorf("invalid recovery envelope digest")}
	return hex.DecodeString(s[7:])
}

func adEnvelopeWrite(w io.Writer,b []byte)error{
	n,err:=w.Write(b)
	if err!=nil{return err}
	if n!=len(b){return io.ErrShortWrite}
	return nil
}

func adEnvelopeAEAD(key []byte)(cipher.AEAD,error){
	block,err:=aes.NewCipher(key)
	if err!=nil{return nil,err}
	return cipher.NewGCM(block)
}

// Sequence and frame length are authenticated along with the entire header.
// A zero-length terminal frame is mandatory and can only be emitted by
// finish, after the caller has completed the object/manifest stream.
func adEnvelopeFrame(aadHash [32]byte,prefix [4]byte,index uint64,length uint32)([12]byte,[44]byte){
	var nonce [12]byte
	copy(nonce[:4],prefix[:])
	binary.BigEndian.PutUint64(nonce[4:],index)
	var aad [44]byte
	copy(aad[:32],aadHash[:])
	binary.BigEndian.PutUint64(aad[32:40],index)
	binary.BigEndian.PutUint32(aad[40:],length)
	return nonce,aad
}

type adEnvelopeWriter struct{
	dst io.Writer
	aead cipher.AEAD
	headerHash [32]byte
	prefix [4]byte
	index,total,limit uint64
	buffer []byte
	plainHash hash.Hash
	binding,pin string
	failed,finished bool
}

// newADEnvelopeWriter generates a fresh random data key for exactly one
// envelope. The caller must bind the digest to reviewed operation/manifest
// identity and protect the public-key provisioning. No local private key,
// plaintext spool, or publication is created. A failed writer is unusable.
func newADEnvelopeWriter(dst io.Writer,recipientDER []byte,pin,binding string,limit uint64)(*adEnvelopeWriter,error){
	if dst==nil||limit==0||limit>adEnvelopeMaxBytes{return nil,fmt.Errorf("invalid envelope byte budget")}
	pub,err:=adEnvelopeRecipient(recipientDER,pin)
	if err!=nil{return nil,err}
	bind,err:=adEnvelopeDigestBytes(binding)
	if err!=nil{return nil,err}
	keyPin,err:=adEnvelopeDigestBytes(pin)
	if err!=nil{return nil,err}
	key:=make([]byte,32)
	defer clear(key)
	if _,err:=io.ReadFull(rand.Reader,key);err!=nil{return nil,err}
	aead,err:=adEnvelopeAEAD(key)
	if err!=nil{return nil,err}
	w:=&adEnvelopeWriter{dst:dst,aead:aead,limit:limit,buffer:make([]byte,0,adEnvelopeChunk),plainHash:sha256.New(),binding:binding,pin:pin}
	if _,err:=io.ReadFull(rand.Reader,w.prefix[:]);err!=nil{return nil,err}
	header:=make([]byte,adEnvelopeHeaderBytes)
	copy(header[:8],adEnvelopeMagic)
	copy(header[8:40],bind)
	copy(header[40:72],keyPin)
	copy(header[72:76],w.prefix[:])
	// OAEP label domain-separates this purpose and binds the header prefix.
	wrapped,err:=rsa.EncryptOAEP(sha256.New(),rand.Reader,pub,key,header[:76])
	if err!=nil{return nil,err}
	binary.BigEndian.PutUint16(header[76:],uint16(len(wrapped)))
	header=append(header,wrapped...)
	w.headerHash=sha256.Sum256(header)
	if err:=adEnvelopeWrite(dst,header);err!=nil{return nil,err}
	return w,nil
}

func (w *adEnvelopeWriter) frame(p []byte)error{
	if w.index>=1<<32{return fmt.Errorf("envelope frame limit exceeded")}
	length:=uint32(len(p))
	nonce,aad:=adEnvelopeFrame(w.headerHash,w.prefix,w.index,length)
	var size [4]byte
	binary.BigEndian.PutUint32(size[:],length)
	if err:=adEnvelopeWrite(w.dst,size[:]);err!=nil{return err}
	if err:=adEnvelopeWrite(w.dst,w.aead.Seal(nil,nonce[:],p,aad[:]));err!=nil{return err}
	w.index++
	return nil
}

func (w *adEnvelopeWriter) Write(p []byte)(int,error){
	if w.failed||w.finished{return 0,fmt.Errorf("recovery envelope not writable")}
	if uint64(len(p))>w.limit-w.total{
		w.abort()
		return 0,fmt.Errorf("recovery envelope byte limit exceeded")
	}
	n:=0
	for len(p)>0{
		take:=min(len(p),adEnvelopeChunk-len(w.buffer))
		w.buffer=append(w.buffer,p[:take]...)
		_,_=w.plainHash.Write(p[:take])
		w.total+=uint64(take)
		n+=take
		p=p[take:]
		if len(w.buffer)==adEnvelopeChunk{
			if err:=w.frame(w.buffer);err!=nil{w.abort();return n,err}
			clear(w.buffer)
			w.buffer=w.buffer[:0]
		}
	}
	return n,nil
}

// abort never writes a terminal frame. This makes incomplete objects
// unverifiable. It cannot erase expanded cipher keys or runtime copies.
func (w *adEnvelopeWriter) abort(){
	w.failed=true
	clear(w.buffer)
	w.buffer=nil
	w.aead=nil
}

func (w *adEnvelopeWriter) finish()(out adEnvelopeEvidence,err error){
	if w.failed||w.finished{return out,fmt.Errorf("recovery envelope cannot finish")}
	defer func(){if err!=nil{w.abort()}}()
	if len(w.buffer)>0{
		if err=w.frame(w.buffer);err!=nil{return out,err}
	}
	if err=w.frame(nil);err!=nil{return out,err}
	clear(w.buffer)
	w.buffer=nil
	w.aead=nil
	w.finished=true
	return adEnvelopeEvidence{adEnvelopeProfile,w.pin,w.binding,fmt.Sprintf("sha256:%x",w.plainHash.Sum(nil)),w.total,"encrypted_bytes_written_durability_unverified"},nil
}

// Shared authenticated-envelope header decoder. Frame authentication remains
// mandatory; opening a header by itself is not package verification.
type adEnvelopeReadHeader struct {
 aead cipher.AEAD
 headerHash [32]byte
 prefix [4]byte
 bytes int64
}
func readADEnvelopeHeader(src io.Reader,private *rsa.PrivateKey,pin,binding string)(result adEnvelopeReadHeader,err error){
 if src==nil||private==nil{return result,fmt.Errorf("invalid envelope header inputs")}
	if err:=private.Validate();err!=nil{return result,err}
	der,err:=x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err!=nil{return result,err}
	if _,err:=adEnvelopeRecipient(der,pin);err!=nil{return result,err}
	bind,err:=adEnvelopeDigestBytes(binding)
	if err!=nil{return result,err}
	keyPin,err:=adEnvelopeDigestBytes(pin)
	if err!=nil{return result,err}
	header:=make([]byte,adEnvelopeHeaderBytes)
	if _,err:=io.ReadFull(src,header);err!=nil{return result,err}
	if string(header[:8])!=adEnvelopeMagic||!bytes.Equal(header[8:40],bind)||!bytes.Equal(header[40:72],keyPin){
		return result,fmt.Errorf("recovery envelope identity mismatch")
	}
	n:=int(binary.BigEndian.Uint16(header[76:]))
	if n!=private.Size(){return result,fmt.Errorf("wrapped key size mismatch")}
	wrapped:=make([]byte,n)
	if _,err:=io.ReadFull(src,wrapped);err!=nil{return result,err}
	key,err:=rsa.DecryptOAEP(sha256.New(),rand.Reader,private,wrapped,header[:76])
	if err!=nil{return result,err}
	defer clear(key)
	if len(key)!=32{return result,fmt.Errorf("unexpected recovery data key length")}
	aead,err:=adEnvelopeAEAD(key)
	if err!=nil{return result,err}
	headerHash:=sha256.Sum256(append(header,wrapped...))
	var prefix [4]byte
	copy(prefix[:],header[72:76])
 return adEnvelopeReadHeader{aead,headerHash,prefix,int64(adEnvelopeHeaderBytes+n)},nil
}

// verifyADEnvelope independently authenticates every frame and the exact
// terminal/EOF. No plaintext is returned, logged or written to disk.
// A successful check proves only envelope integrity under this recipient;
// it does not authenticate the capture host or establish AD completeness.
func verifyADEnvelope(src io.Reader,private *rsa.PrivateKey,pin,binding string,limit uint64)(out adEnvelopeEvidence,err error){
	return inspectADEnvelope(src,private,pin,binding,limit,nil)
}

// Internal consumers may inspect authenticated frames in memory. They must
// not publish anything until the terminal frame and exact EOF are verified.
func inspectADEnvelope(src io.Reader,private *rsa.PrivateKey,pin,binding string,limit uint64,consume func([]byte)error)(out adEnvelopeEvidence,err error){
	if src==nil||private==nil||limit==0||limit>adEnvelopeMaxBytes{return out,fmt.Errorf("invalid envelope verification inputs")}
	h,err:=readADEnvelopeHeader(src,private,pin,binding)
	if err!=nil{return out,err}
	aead,headerHash,prefix:=h.aead,h.headerHash,h.prefix
	hash:=sha256.New()
	buf:=make([]byte,adEnvelopeChunk+aead.Overhead())
	defer clear(buf)
	var total uint64
	shortFrame:=false
	for index:=uint64(0);index<1<<32;index++{
		var size [4]byte
		if _,err:=io.ReadFull(src,size[:]);err!=nil{return out,fmt.Errorf("missing or incomplete envelope frame: %w",err)}
		length:=binary.BigEndian.Uint32(size[:])
		if length>adEnvelopeChunk||uint64(length)>limit-total||(shortFrame&&length!=0){return out,fmt.Errorf("invalid recovery envelope frame length")}
		ciphertext:=buf[:int(length)+aead.Overhead()]
		if _,err:=io.ReadFull(src,ciphertext);err!=nil{return out,err}
		nonce,aad:=adEnvelopeFrame(headerHash,prefix,index,length)
		plain,err:=aead.Open(ciphertext[:0],nonce[:],ciphertext,aad[:])
		if err!=nil{return out,fmt.Errorf("recovery envelope authentication failed: %w",err)}
		if length==0{
			var extra [1]byte
			if n,err:=io.ReadFull(src,extra[:]);n!=0||err!=io.EOF{return out,fmt.Errorf("trailing or unreadable recovery envelope bytes")}
			return adEnvelopeEvidence{adEnvelopeProfile,pin,binding,fmt.Sprintf("sha256:%x",hash.Sum(nil)),total,"envelope_authenticated_coverage_unverified"},nil
		}
		_,_=hash.Write(plain)
		if consume!=nil{if err:=consume(plain);err!=nil{clear(plain);return out,err}}
		clear(plain)
		total+=uint64(length)
		shortFrame=length<adEnvelopeChunk
	}
	return out,fmt.Errorf("missing terminal frame within envelope limit")
}
