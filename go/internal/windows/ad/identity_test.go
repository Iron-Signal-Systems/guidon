// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"testing"
	"time"
)

func TestMachineRole(t *testing.T) {
	for n := uint32(0); n < 6; n++ {
		if role, err := machineRole(n); err != nil || role == "" {
			t.Fatalf("role %d: %q %v", n, role, err)
		}
	}
	if _, err := machineRole(6); err == nil {
		t.Fatal("accepted unknown role")
	}
}
func TestValidateIdentity(t *testing.T) {
	valid := Identity{ObservedUTC: time.Now(), Hostname: "dc", MachineRole: "primary_domain_controller", DomainDNS: "example.test", ForestDNS: "example.test", DomainGUID: "11111111-2222-3333-4444-555555555555", OSBuild: 14393, OSProductType: 2}
	for _, build := range []uint32{14393, 17763, 20348, 26100} {
		i := valid
		i.OSBuild = build
		if err := validateIdentity(i); err != nil {
			t.Fatal(err)
		}
	}
	for _, change := range []func(*Identity){func(i *Identity) { i.Hostname = "" }, func(i *Identity) { i.ObservedUTC = time.Time{} }, func(i *Identity) { i.OSBuild = 0 }, func(i *Identity) { i.MachineRole = "member_server" }, func(i *Identity) { i.OSProductType = 3 }, func(i *Identity) { i.DomainDNS = "" }, func(i *Identity) { i.ForestDNS = "" }, func(i *Identity) { i.DomainGUID = "" }} {
		i := valid
		change(&i)
		if err := validateIdentity(i); err == nil {
			t.Fatalf("accepted invalid identity: %+v", i)
		}
	}
}
