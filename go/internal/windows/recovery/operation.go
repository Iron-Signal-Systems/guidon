// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// createOperationClaim creates a non-reusable record in an already protected
// local state directory. It never truncates an existing operation. A flushed
// file alone is not proof of crash-durable directory publication.
func createOperationClaim(dir,operationID string,record []byte) error {
	if !filepath.IsAbs(dir) || !uuid(operationID,true) || len(record)==0 || len(record)>maxPolicyBytes {
		return fmt.Errorf("invalid operation claim")
	}
	path:=filepath.Join(dir,operationID+".claim")
	f,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
	if err!=nil {return fmt.Errorf("exclusive operation claim: %w",err)}
	n,err:=f.Write(record)
	if err==nil && n!=len(record) {err=io.ErrShortWrite}
	if err==nil {err=f.Sync()}
	closeErr:=f.Close()
	if err!=nil {return fmt.Errorf("operation claim incomplete (retained): %w",err)}
	if closeErr!=nil {return fmt.Errorf("operation claim close: %w",closeErr)}
	return nil
}
