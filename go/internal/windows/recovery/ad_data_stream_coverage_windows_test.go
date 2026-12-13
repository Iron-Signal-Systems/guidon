// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import "testing"

func TestADCapturedDataStreamCoverage(t *testing.T){
	want:=[]ADStreamObservation{{Name:"::$DATA",SizeBytes:10},{Name:":extra:$DATA",SizeBytes:4}}
	got:=adBackupStreamEvidence{DataObjects:[]adCapturedDataStream{{"::$DATA",10},{":extra:$DATA",4}}}
	if err:=matchADCapturedDataStreams("file",10,want,got);err!=nil{t.Fatal(err)}
	for _,bad:=range []adBackupStreamEvidence{
		{DataObjects:[]adCapturedDataStream{{"::$DATA",9},{":extra:$DATA",4}}},
		{DataObjects:[]adCapturedDataStream{{"::$DATA",10}}},
		{DataObjects:[]adCapturedDataStream{{"::$DATA",10},{":extra:$DATA",4},{":extra:$DATA",4}}},
		{DataObjects:got.DataObjects,SparseBlocks:1},
	}{
		if err:=matchADCapturedDataStreams("file",10,want,bad);err==nil{t.Fatal("incomplete stream coverage accepted")}
	}
	if err:=matchADCapturedDataStreams("file",0,[]ADStreamObservation{{Name:"::$DATA"}},adBackupStreamEvidence{});err!=nil{t.Fatal(err)}
}
