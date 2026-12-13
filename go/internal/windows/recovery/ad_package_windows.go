// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"io"
)

// Native snapshot object adapter. Inventory review and same-session
// ownership are prerequisites; this function cannot establish them.
func (w *adPackageWriter)addShadowObject(r *adShadowReader,original,kind string,declarations []uint32,maxBytes uint64)error{
	return w.add(kind,original,func(dst io.Writer)(adManifestEntry,error){
		e,err:=captureADShadowObject(r,original,kind,dst,maxBytes)
		if err!=nil{return adManifestEntry{},err}
		if e.State!="backup_stream_written_coverage_unverified"||e.OriginalPath!=original||e.Kind!=kind{
			return adManifestEntry{},fmt.Errorf("incomplete native AD object evidence")
		}
		return adManifestEntry{Kind:e.Kind,Source:e.OriginalPath,VolumeSerial:e.VolumeSerial,FileID:e.FileID,
			LinkCount:e.LinkCount,Attributes:e.Attributes,CreationFiletime:e.CreationFiletime,
			LastAccessFiletime:e.LastAccessFiletime,LastWriteFiletime:e.LastWriteFiletime,SizeBytes:e.SizeBytes,
			Declarations:append([]uint32(nil),declarations...)},nil
	})
}
