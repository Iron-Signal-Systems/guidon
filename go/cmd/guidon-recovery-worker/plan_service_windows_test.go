// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import "testing"

func TestServiceDefinitionsDistinct(t *testing.T) {
	probe:=planOptions{}.serviceDefinition()
	capture:=planOptions{capture:true}.serviceDefinition()
	if probe.name!="GuidonRecoveryPlanProbe" || probe.display!="Guidon Recovery Plan Probe" || probe.verb!="service-plan" {
		t.Fatalf("unexpected probe definition: %+v",probe)
	}
	if capture.name!="GuidonLocalCaptureLab" || capture.display!="Guidon Local Capture Lab" || capture.verb!="service-lab-capture" {
		t.Fatalf("unexpected capture definition: %+v",capture)
	}
	if probe.name==capture.name || probe.display==capture.display || probe.verb==capture.verb {t.Fatal("service identities collide")}
	if (planOptions{}).serviceName()!=probe.name || (planOptions{capture:true}).serviceName()!=capture.name {t.Fatal("runtime service identity mismatch")}
}
