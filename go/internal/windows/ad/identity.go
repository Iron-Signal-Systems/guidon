// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"fmt"
	"strings"
	"time"
)

// Identity describes only the local machine and its observed domain identity.
type Identity struct {
	ObservedUTC   time.Time `json:"observed_utc"`
	Hostname      string    `json:"hostname"`
	MachineRole   string    `json:"machine_role"`
	DomainDNS     string    `json:"domain_dns"`
	ForestDNS     string    `json:"forest_dns"`
	DomainGUID    string    `json:"domain_guid,omitempty"`
	OSBuild       uint32    `json:"os_build"`
	OSProductType uint8     `json:"os_product_type"`
	TopologyState string    `json:"topology_state"`
	RecoveryState string    `json:"recovery_state"`
}

func machineRole(role uint32) (string, error) {
	switch role {
	case 0:
		return "standalone_workstation", nil
	case 1:
		return "member_workstation", nil
	case 2:
		return "standalone_server", nil
	case 3:
		return "member_server", nil
	case 4:
		return "backup_domain_controller", nil
	case 5:
		return "primary_domain_controller", nil
	default:
		return "", fmt.Errorf("unknown native machine role %d", role)
	}
}

func validateIdentity(i Identity) error {
	if strings.TrimSpace(i.Hostname) == "" || i.ObservedUTC.IsZero() || i.OSBuild == 0 {
		return fmt.Errorf("missing machine identity or OS observation")
	}
	if i.MachineRole != "primary_domain_controller" && i.MachineRole != "backup_domain_controller" {
		return fmt.Errorf("local machine is not a domain controller: %s", i.MachineRole)
	}
	if i.OSProductType != 2 {
		return fmt.Errorf("OS product type %d is not a domain controller", i.OSProductType)
	}
	if strings.TrimSpace(i.DomainDNS) == "" || strings.TrimSpace(i.ForestDNS) == "" || i.DomainGUID == "" {
		return fmt.Errorf("required domain identity missing")
	}
	return nil
}
