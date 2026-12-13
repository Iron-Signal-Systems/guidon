// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func adTestJunctionBuffer(sub,print string)[]byte{
	s,p:=utf16.Encode([]rune(sub)),utf16.Encode([]rune(print))
	b:=make([]byte,16+2*(len(s)+1+len(p)+1))
	binary.LittleEndian.PutUint32(b[:4],adMountPointTag)
	binary.LittleEndian.PutUint16(b[4:6],uint16(len(b)-8))
	binary.LittleEndian.PutUint16(b[10:12],uint16(len(s)*2))
	binary.LittleEndian.PutUint16(b[12:14],uint16((len(s)+1)*2))
	binary.LittleEndian.PutUint16(b[14:16],uint16(len(p)*2))
	for i,u:=range s{binary.LittleEndian.PutUint16(b[16+2*i:],u)}
	for i,u:=range p{binary.LittleEndian.PutUint16(b[16+2*(len(s)+1+i):],u)}
	return b
}

func TestADJunctionDecode(t *testing.T){
	b:=adTestJunctionBuffer(`\??\D:\Directory\domain`,`D:\Directory\domain`)
	got,err:=decodeADJunction(b)
	if err!=nil||got.substitute!=`\??\D:\Directory\domain`{t.Fatalf("junction %v %v",got,err)}
	binary.LittleEndian.PutUint16(b[10:12],65534)
	if _,err:=decodeADJunction(b);err==nil{t.Fatal("accepted out-of-bounds name")}
	for _,s:=range []string{`\??\UNC\server\share`,`\??\D:\foo\..\bar`,`\??\D:\foo:stream`,`\??\D:\foo.\bar`}{
		if _,err:=localADJunctionTarget(s);err==nil{t.Fatalf("unsafe target accepted %q",s)}
	}
}

func TestADJunctionClassification(t *testing.T){
	root:=candidateVolume+"Directory"
	dos:=`D:\Directory`
	c:=ADRecoveryScopeCandidate{
		Host:ad.Identity{DomainDNS:"example.test"},
		DeclaredSets:[]ADDeclaredFileSet{{WriterID:adDFSRWriterClass,Set:ad.VSSFileSet{Path:dos,Recursive:true}}},
		RootObservations:[]ADWriterPathObservation{{DeclaredPath:dos,ExpandedPath:dos,ResolvedPath:root,State:"root_volume_observed"}},
		ConfiguredPaths:[]ADPathCorrelation{{Role:"dfsr_sysvol_root",Path:ADWriterPathObservation{ExpandedPath:dos+"\\domain",ResolvedPath:root+"\\domain",State:"root_volume_observed"}}},
	}
	for _,tc:=range []struct{path,target,role string}{
		{"sysvol\\example.test",dos+"\\domain","sysvol_domain_alias"},
		{"staging areas\\example.test",dos+"\\staging\\domain","sysvol_staging_alias"},
		{"domain\\DfsrPrivate",`D:\System Volume Information\DFSR\Private\other`,"dfsr_private_link"},
		{"sysvol\\example.test",`E:\Directory\domain`,"unclassified_junction"},
		{"sysvol\\wrong.test",dos+"\\domain","unclassified_junction"},
	}{
		role,_:=classifyADJunction(c,root+"\\"+tc.path,tc.target)
		if role!=tc.role{t.Fatalf("%s: %s",tc.path,role)}
	}
	p:=ADFilePreview{Boundary:ADRecoveryBoundaryObservation{Candidate:c},Issues:[]ADPreviewIssue{
		{Path:root+"\\sysvol\\example.test",ReparseTag:adMountPointTag},
		{Path:root+"\\sysvol\\example.test",ReparseTag:adMountPointTag},
		{Path:root+"\\other",ReparseTag:0xa000000c},
	}}
	calls:=0
	rows,err:=observeADJunctions(p,func(string)(adJunctionNames,error){calls++;return adJunctionNames{substitute:`\??\D:\Directory\domain`},nil})
	if err!=nil||calls!=1||len(rows)!=2||rows[0].Role!="sysvol_domain_alias"||rows[1].State!="reparse_review_required"{t.Fatalf("observations %+v %v",rows,err)}
}
