// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

const (
	systemPlanReserved = `\\?\Volume{2e98fc22-0000-0000-0000-100000000000}\`
	systemPlanOS       = `\\?\Volume{2e98fc22-0000-0000-0000-501f00000000}\`
)

func systemStatePlanFixture() (ad.VSSInventory, []Target, time.Time) {
	now := time.Date(2026, time.December, 16, 9, 0, 0, 0, time.UTC)
	in := ad.VSSInventory{ObservedUTC: now, Host: ad.Identity{Hostname: "fixture", OSBuild: 14393}}
	add := func(id, name string, usage uint32, cs ...ad.VSSComponentObservation) {
		instance := fmt.Sprintf("10000000-0000-4000-8000-%012d", len(in.Writers)+1)
		in.Writers = append(in.Writers, ad.VSSWriterObservation{
			WriterID: id, InstanceID: instance, Name: name, Usage: usage,
			ComponentCount: uint32(len(cs)), Details: &ad.VSSWriterDetails{Components: cs},
		})
	}
	file := func(name string) ad.VSSComponentObservation {
		return ad.VSSComponentObservation{Type: 2, Name: name,
			FileSets: []ad.VSSFileSet{{Path: `C:\fixture`, Filespec: "*"}},
		}
	}
	add("b2014c9e-8711-4c5c-a5a9-3cf384484757", "NTDS", 1, file("ntds"))
	add("2707761b-2324-473d-88eb-eb007a359533", "DFSR", 1, file("SYSVOL"))
	add("afbab4a2-367d-4d15-a586-71dbb18f8485", "Registry", 1, file("Registry"))
	add("d61d61c8-d73a-4eee-8cdd-f6f9786b7124", "Task Scheduler", 1, file("TasksStore"))
	add("75dfb225-e2e4-4d39-9ac9-ffaff65ddf06", "VSS Metadata Store", 1, file("WriterMetadataStore"))
	add("0bada1de-01a9-4625-8278-69e735f39dd2", "Performance Counters", 1, file("PerformanceCounters"))
	add("542da469-d3e1-473c-9f4f-7847f01fc64f", "COM+ REGDB", 1, file("COM+ REGDB"))
	add("a6ad56c2-b509-4e6c-bb19-49d8f43532f0", "WMI", 2, file("WMI"))
	excluded := file("Win32 Services Files")
	excluded.Flags = notSystemStateFlag
	add(systemWriterClass, "System Writer", 1, file("System Files"), excluded)
	asr := []ad.VSSComponentObservation{
		{Type: 2, Name: "ASR", LogicalPath: "ASR"},
		{Type: 2, Name: "BCD", LogicalPath: "BCD"},
	}
	for _, name := range []string{
		"Volume{2e98fc22-0000-0000-0000-100000000000}",
		"Volume{2e98fc22-0000-0000-0000-501f00000000}",
		"Volume{58388df4-c3a2-40d7-ac4f-1a55783353fe}",
		"Volume{4fc1929b-db0b-4344-8835-0a2c634da644}",
	} {
		asr = append(asr, ad.VSSComponentObservation{Type: 2, Name: name, LogicalPath: "Volumes"})
	}
	for i := 0; i < 4; i++ {
		asr = append(asr, ad.VSSComponentObservation{Type: 2, Name: fmt.Sprintf("harddisk%d", i), LogicalPath: "Disks"})
	}
	add(asrWriterClass, "ASR", 1, asr...)
	add("4dc3bdd4-ab48-4d07-adb0-3bee2926fd7f", "Optimization", 3)
	return in, []Target{
		{VolumeGUID: systemPlanReserved, DiskNumber: 0},
		{VolumeGUID: systemPlanOS, DiskNumber: 0},
	}, now.Add(time.Second)
}

func TestADSystemStatePlan(t *testing.T) {
	in, critical, now := systemStatePlanFixture()
	got, err := buildADSystemStatePlan(in, critical, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.WritersObserved != 11 || got.SystemStateWriters != 10 ||
		got.ADCoreCandidateWriters != 3 || got.AdditionalSystemStateWriters != 7 ||
		got.FlagRequiredComponents != 19 || got.FlagExcludedComponents != 1 ||
		got.ASRVolumesObserved != 4 || got.ASRDisksObserved != 4 ||
		got.ASRCriticalVolumeMatches != 2 || got.ASRCriticalDiskMatches != 1 ||
		len(got.CriticalVolumes) != 2 {
		t.Fatalf("system-state accounting mismatch: %+v", got)
	}
	for _, v := range got.CriticalVolumes {
		if !v.ASRVolumeRequiredMatch || !v.ASRDiskRequiredMatch {
			t.Fatal("critical volume or disk not matched")
		}
	}
	for _, w := range got.Writers {
		if w.WriterID == systemWriterClass {
			if len(w.Components) != 2 || !w.Components[0].FlagRequired || w.Components[1].FlagRequired ||
				w.Components[1].Disposition != "flag_excluded_from_system_state" || w.CoreCandidate {
				t.Fatal("System Writer exclusion or core comparison incorrect")
			}
		}
		if w.WriterID == asrWriterClass {
			for _, c := range w.Components {
				if !strings.HasPrefix(c.Disposition, "asr_") || !c.FlagRequired {
					t.Fatal("ASR was treated as ordinary file selection")
				}
			}
		}
	}
	if got.State != "system_state_plan_review_required" ||
		got.CoverageState != "not_established" || got.CaptureState != "not_performed" ||
		got.AuthorizationState != "not_performed" ||
		!slices.Contains(got.Blockers, "system_state_writers_outside_ad_core_candidate") {
		t.Fatal("system-state plan promoted to capture or recovery authority")
	}
	if slices.Contains(got.Blockers, "critical_volume_asr_correlation_requires_review") ||
		slices.Contains(got.Blockers, "critical_disk_asr_correlation_requires_review") {
		t.Fatal("matched critical identities were reported as unresolved")
	}
	t.Log("SYSTEM_STATE_PLAN_FIXTURE_PASS writers=11 system_state=10 core=3 required_flags=19 excluded_flags=1 critical_volumes=2 asr_volumes=4 asr_disks=4")
}

func TestADSystemStatePlanRefusals(t *testing.T) {
	in, critical, now := systemStatePlanFixture()
	for _, bad := range [][]Target{nil, {critical[0], critical[0]}, {{VolumeGUID: "C:"}}} {
		if _, err := buildADSystemStatePlan(in, bad, now); err == nil {
			t.Fatal("accepted invalid critical volume observation")
		}
	}
	if _, err := buildADSystemStatePlan(in, critical, time.Time{}); err == nil {
		t.Fatal("accepted missing critical observation time")
	}
	in.Writers[0].ComponentCount++
	if _, err := buildADSystemStatePlan(in, critical, now); err == nil {
		t.Fatal("accepted inconsistent component count")
	}
	in.Writers[0].ComponentCount--
	in.Writers[1].InstanceID = in.Writers[0].InstanceID
	if _, err := buildADSystemStatePlan(in, critical, now); err == nil {
		t.Fatal("accepted duplicate writer instance")
	}
}

func TestADSystemStatePlanUnresolved(t *testing.T) {
	in, critical, now := systemStatePlanFixture()
	// WSB and ASR disagree about a critical source disk. The planner must
	// report the mismatch rather than authorize another disk.
	critical[0].DiskNumber = 99
	// A required ASR volume flagged as non-system-state cannot match
	// a critical source, even though its name is syntactically valid.
	in.Writers[9].Details.Components[2].Flags = notSystemStateFlag
	// Unknown ASR shape, unknown system-state flags and unresolved
	// dependency must all remain individually visible.
	in.Writers[9].Details.Components[3].Name = "Volume{bad}"
	in.Writers[3].Details.Components[0].Flags = 0x80000000
	in.Writers[3].Details.Components[0].Dependencies = []ad.VSSDependency{
		{WriterID: "missing", ComponentName: "missing"},
		{WriterID: systemWriterClass, ComponentName: "Win32 Services Files"},
	}
	got, err := buildADSystemStatePlan(in, critical, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{
		"critical_volume_asr_correlation_requires_review",
		"critical_disk_asr_correlation_requires_review",
		"asr_component_shape_requires_review",
		"system_state_component_flags_require_review",
		"system_state_dependencies_unresolved",
		"system_state_dependencies_outside_flag_required_set",
	} {
		if !slices.Contains(got.Blockers, b) {
			t.Fatalf("missing blocker %s", b)
		}
	}
	if got.ASRCriticalVolumeMatches != 0 || got.ASRCriticalDiskMatches != 1 ||
		got.UnresolvedDependencyEdges != 1 || got.OutsideRequiredDependencies != 1 {
		t.Fatal("unresolved observations were miscounted")
	}
	// Missing mandatory writer remains a blocker, not an empty success.
	in, critical, now = systemStatePlanFixture()
	in.Writers = append(in.Writers[:8], in.Writers[9:]...)
	got, err = buildADSystemStatePlan(in, critical, now)
	if err != nil || !slices.Contains(got.Blockers, "system_writer_identity_or_usage_requires_review") {
		t.Fatalf("missing System Writer not reported: %+v %v", got, err)
	}
}

func TestADASRComponentShape(t *testing.T) {
	for _, name := range []string{"harddisk", "harddisk01", "harddisk-1", "harddisk4294967296"} {
		kind, _, disk := classifyADASRComponent(ad.VSSComponentObservation{LogicalPath: "Disks", Name: name})
		if kind != "asr_component_shape_requires_review" || disk != nil {
			t.Fatalf("invalid disk identity accepted: %s", name)
		}
	}
	kind, _, disk := classifyADASRComponent(ad.VSSComponentObservation{LogicalPath: "Disks", Name: "harddisk0"})
	if kind != "asr_disk_observed" || disk == nil || *disk != 0 {
		t.Fatal("disk zero was not retained")
	}
}
