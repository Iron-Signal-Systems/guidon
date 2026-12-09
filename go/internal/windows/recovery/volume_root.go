// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import "fmt"

// ValidateVolumeRoot rejects non-volume paths and non-root volume GUID paths.
func ValidateVolumeRoot(path string) error {
	if len(path)!=49 {return fmt.Errorf("expected volume GUID root")}
	_,err:=guidRoot(path)
	return err
}
