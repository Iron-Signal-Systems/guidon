// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"strings"
)

// Verify the ordinary NTFS data stream set and lengths independently
// of BackupRead framing. Sparse block layout requires a separate reviewed
// reconstruction check; do not accept sparse coverage merely from counts.
func matchADCapturedDataStreams(kind string,size uint64,expected []ADStreamObservation,captured adBackupStreamEvidence)error{
	if kind!="file"&&kind!="directory"{return fmt.Errorf("ordinary data stream check requires file or directory")}
	if captured.SparseBlocks!=0{return fmt.Errorf("sparse backup stream coverage requires review")}
	want:=map[string]uint64{}
	for _,s:=range expected{
		if !strings.HasPrefix(s.Name,":")||!strings.HasSuffix(s.Name,":$DATA"){return fmt.Errorf("unsupported native data stream type")}
		if _,ok:=want[s.Name];ok{return fmt.Errorf("duplicate native data stream")}
		want[s.Name]=s.SizeBytes
	}
	if kind=="file"{
		n,ok:=want["::$DATA"]
		if !ok||n!=size{return fmt.Errorf("unnamed native stream differs from file size")}
	}
	seen:=map[string]bool{}
	for _,s:=range captured.DataObjects{
		if seen[s.Name]{return fmt.Errorf("duplicate captured data stream")}
		seen[s.Name]=true
		n,ok:=want[s.Name]
		if !ok||n!=s.Bytes{return fmt.Errorf("captured data stream absent from native inventory or length mismatch")}
		delete(want,s.Name)
	}
	// BackupRead may omit an empty unnamed stream. Its zero logical length
	// is independently known; named streams must still be represented.
	for name,n:=range want{
		if name!="::$DATA"||n!=0{return fmt.Errorf("required native data stream absent from capture")}
	}
	return nil
}
