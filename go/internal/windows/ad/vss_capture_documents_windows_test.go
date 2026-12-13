// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"bytes"
	"errors"
	"testing"
)

func TestADVSSXMLCodeUnits(t *testing.T){
	b,err:=encodeADVSSXML([]uint16{'<','x','>',0xd83d,0xde00})
	if err!=nil||!bytes.Equal(b,[]byte{0x3c,0,0x78,0,0x3e,0,0x3d,0xd8,0,0xde}){
		t.Fatalf("VSS XML bytes %x %v",b,err)
	}
	for _,u:=range [][]uint16{nil,{0},{0xd800},{0xdc00},{0xd800,'x'}}{
		if _,err:=encodeADVSSXML(u);err==nil{t.Fatal("invalid native XML units accepted")}
	}
}

func TestADVSSCompletionOrdering(t *testing.T){
	r:=&adCopyRequester{stage:"metadata_ready"}
	if _,err:=r.writerDocuments();err==nil{t.Fatal("metadata before snapshot accepted")}
	if err:=r.markComponentsSuccessful();err==nil{t.Fatal("component success before snapshot accepted")}
	if _,err:=r.requesterDocument();err==nil{t.Fatal("requester XML before results accepted")}
	if err:=r.complete(func()error{return nil});err==nil{t.Fatal("premature completion accepted")}
	r.stage="requester_document_observed"
	if err:=r.complete(nil);err==nil{t.Fatal("missing persistence gate accepted")}
	if err:=r.complete(func()error{return errors.New("injected storage failure")});err==nil||r.stage!="requester_document_observed"{t.Fatal("failed persistence advanced VSS")}
	for _,s:=range []string{"backup_complete_event_observed","backup_complete_writer_status_observed"}{
		if adVSSAbortRequired(s){t.Fatal("completed VSS event would be aborted")}
	}
	if !adVSSAbortRequired("backup_complete_attempted"){t.Fatal("unknown completion must remain cleanup review")}
}
