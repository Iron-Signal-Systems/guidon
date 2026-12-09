// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import "fmt"

// LabCaptureApproval pins the exact signed policy and one-use operation
// explicitly reviewed by a local administrator. It is not a new signature,
// a production authorization assertion, or permission to restore anything.
type LabCaptureApproval struct {
	OperationID string
	PolicySHA256 string
	AuthorityPin string
}

func (a LabCaptureApproval) validate() error {
	if !uuid(a.OperationID,true) || !validDigest(a.PolicySHA256) || !validDigest(a.AuthorityPin) {
		return fmt.Errorf("exact lab operation, policy digest and authority pin required")
	}
	return nil
}

func ValidateLabCaptureApproval(a LabCaptureApproval) error {return a.validate()}

func (a LabCaptureApproval) matchValues(operation,policy,pin string) error {
	if err:=a.validate();err!=nil {return err}
	if a.OperationID!=operation || a.PolicySHA256!=policy || a.AuthorityPin!=pin {
		return fmt.Errorf("explicit lab approval does not match verified staged policy")
	}
	return nil
}
