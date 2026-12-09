// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import "testing"

func TestGUIDRoot(t *testing.T) {
	g:=`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`
	for _,p:=range []string{g,g+"NTDS\\ntds.dit",`\\?\volume{01234567-89AB-CDEF-0123-456789ABCDEF}\SYSVOL`} {
		if got,err:=guidRoot(p);err!=nil || got!=g {t.Fatalf("%q %v",got,err)}
	}
	for _,bad:=range []string{`C:\Windows`,`\\server\share`,g[:48],`\\?\Volume{xxxxxxxx-89ab-cdef-0123-456789abcdef}\`} {
		if _,err:=guidRoot(bad);err==nil {t.Fatalf("accepted %q",bad)}
	}
}

func TestExplicitSources(t *testing.T) {
	a:=`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`
	b:=`\\?\Volume{11234567-89ab-cdef-0123-456789abcdef}\`
	c:=`\\?\Volume{21234567-89ab-cdef-0123-456789abcdef}\`
	s:=[]Target{{VolumeGUID:b},{VolumeGUID:a},{VolumeGUID:b}}
	if got,err:=explicitSourceArgument(c,s);err!=nil || got!="-include:"+a+","+b {t.Fatalf("%q %v",got,err)}
	if _,err:=explicitSourceArgument(a,s);err==nil {t.Fatal("accepted destination in source set")}
	if _,err:=explicitSourceArgument(c,nil);err==nil {t.Fatal("accepted empty source set")}
	s[0].VolumeGUID=b+"folder"
	if _,err:=explicitSourceArgument(c,s);err==nil {t.Fatal("accepted non-root path")}
}
