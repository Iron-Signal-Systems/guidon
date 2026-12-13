// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"io"
)

// Fixed local-only transport. No arbitrary commands or secret-bearing
// arguments. One message contains four signed artifacts and a raw
// Ed25519 seed. The caller owns and clears the input buffer.
const adIngressMaxArtifact=65536
const adIngressHeader=8+4*4+36+32
const adIngressMax=adIngressHeader+4*adIngressMaxArtifact
const adIngressMagic="GADJOB01"

type adIngressRequest struct{
	job,jobSig,approval,approvalSig []byte
	signatureID string
	private ed25519.PrivateKey
}
func (r *adIngressRequest)close(){clear(r.private);r.private=nil}

func decodeADIngress(raw []byte)(out adIngressRequest,err error){
	if len(raw)<adIngressHeader||len(raw)>adIngressMax||string(raw[:8])!=adIngressMagic{return out,fmt.Errorf("invalid AD ingress frame")}
	pos:=adIngressHeader
	values:=[]*[]byte{&out.job,&out.jobSig,&out.approval,&out.approvalSig}
	for i,dst:=range values{
		n:=int(binary.LittleEndian.Uint32(raw[8+4*i:]))
		if n==0||n>adIngressMaxArtifact||n>len(raw)-pos{return adIngressRequest{},fmt.Errorf("invalid AD ingress artifact length")}
		*dst=raw[pos:pos+n]
		pos+=n
	}
	if pos!=len(raw){return adIngressRequest{},fmt.Errorf("trailing AD ingress bytes")}
	out.signatureID=string(raw[24:60])
	out.private=ed25519.NewKeyFromSeed(raw[60:92])
	return out,nil
}

func readADIngressInput(r io.Reader)([]byte,error){
	b,err:=io.ReadAll(io.LimitReader(r,adIngressMax+1))
	if err!=nil||len(b)>adIngressMax{clear(b);return nil,fmt.Errorf("AD ingress input read or length failure")}
	req,err:=decodeADIngress(b)
	if err!=nil{clear(b);return nil,err}
	req.close()
	return b,nil
}
