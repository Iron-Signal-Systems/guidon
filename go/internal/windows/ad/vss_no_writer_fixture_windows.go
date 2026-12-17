// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"syscall"
	"unsafe"
)

// VSS_CTX_FILE_SHARE_BACKUP is nonpersistent, auto-release and no-writers.
// https://learn.microsoft.com/windows/win32/api/vss/ne-vss-vss_snapshot_context
const vssContextNoWriters = 0x10

// ADNoWriterSnapshotMember records metadata only; no shadow contents are read.
type ADNoWriterSnapshotMember struct {
	VolumeGUID string `json:"volume_guid"`
	SetID string `json:"set_id"`
	SnapshotID string `json:"snapshot_id"`
	ProviderID string `json:"provider_id"`
	Attributes uint32 `json:"attributes"`
	State uint32 `json:"native_state"`
}

// ADNoWriterSnapshotFixtureResult deliberately separates snapshot creation,
// mapping, and point-in-time cleanup from capture and recovery.
type ADNoWriterSnapshotFixtureResult struct {
	State string `json:"state"`
	Stage string `json:"stage"`
	Context string `json:"context"`
	Defined []ADCopySnapshot `json:"defined"`
	Members []ADNoWriterSnapshotMember `json:"members"`
	CleanupState string `json:"cleanup_state"`
	AbsenceState string `json:"absence_state"`
	WriterCoordinationState string `json:"writer_coordination_state"`
	CoverageState string `json:"coverage_state"`
	CaptureState string `json:"capture_state"`
	AuthorizationState string `json:"authorization_state"`
}

// Narrow injectable operations exercise the actual lab lifecycle without
// creating real snapshots in regression tests or exposing production hooks.
type adNoWriterFixtureOps struct {
	define func([]string) ([]ADCopySnapshot, error)
	create func() error
	mappings func() ([]ADNoWriterSnapshotMember, error)
	abortIncomplete func() error
	deleteOwned func() error
	release func()
	verifyAbsent func([]ADCopySnapshot) error
}

func initialADNoWriterFixture() ADNoWriterSnapshotFixtureResult {
	return ADNoWriterSnapshotFixtureResult{
		State: "fixture_not_passed", Stage: "not_started", Context: "vss_ctx_file_share_backup",
		Defined: []ADCopySnapshot{}, Members: []ADNoWriterSnapshotMember{},
		CleanupState: "not_performed", AbsenceState: "not_performed",
		WriterCoordinationState: "not_performed", CoverageState: "not_established",
		CaptureState: "not_performed", AuthorizationState: "not_performed",
	}
}

// RunADNoWriterSnapshotFixture is a dedicated lab lifecycle, not a capture
// coordinator. The existing Identify requester supplies live metadata for
// review; a separate object in the same COM apartment uses the no-writers
// context. Only the two explicitly reviewed volume roots may reach it.
// Evidence must be emitted before DoSnapshotSet; this is not a durable job
// journal and cannot certify post-crash cleanup.
func RunADNoWriterSnapshotFixture(review func(VSSInventory) ([]string, error), recordIDs func([]ADCopySnapshot) error) (out ADNoWriterSnapshotFixtureResult, err error) {
	out = initialADNoWriterFixture()
	if runtime.GOARCH != "amd64" || review == nil || recordIDs == nil {
		return out, fmt.Errorf("invalid no-writer lab fixture boundary")
	}
	_, err = discoverVSS(true, func(inventory VSSInventory, _ *vssInterface) error {
		volumes, err := review(inventory)
		if err != nil {
			return err
		}
		if err := validateADNoWriterFixtureVolumes(volumes); err != nil {
			return err
		}
		r, err := openADContextRequester(vssContextNoWriters)
		if err != nil {
			return err
		}
		ops := adNoWriterFixtureOps{
			define: func(volumes []string) ([]ADCopySnapshot, error) {
				err := r.defineNativeSnapshotSet(volumes)
				// Return even partial definitions for cleanup/evidence.
				ids := make([]ADCopySnapshot, 0, len(r.snapshots))
				for volume, id := range r.snapshots {
					ids = append(ids, ADCopySnapshot{VolumeGUID: volume, SetID: vssGUID(r.set), SnapshotID: vssGUID(id)})
				}
				sort.Slice(ids, func(i, j int) bool { return ids[i].VolumeGUID < ids[j].VolumeGUID })
				return ids, err
			},
			create: func() error { return r.async(vssDoSnapshotSet, "DoSnapshotSet(no writers)") },
			mappings: r.noWriterFixtureMappings,
			abortIncomplete: func() error {
				if r.set == (syscall.GUID{}) { return nil }
				return vssOK("AbortBackup(no writers)", r.call(vssAbortBackup))
			},
			deleteOwned: r.deleteOwnedSnapshots,
			release: r.backup.release,
			verifyAbsent: VerifyADHistoricalSnapshotAbsence,
		}
		out, err = runADNoWriterFixture(ops, volumes, recordIDs)
		return err
	})
	if err != nil {
		// Even a failure releasing the Identify metadata is not PASS.
		out.State = "fixture_not_passed"
	}
	return out, err
}

// openADContextRequester assumes the caller owns a locked, initialized COM
// apartment. The requester is either a no-writers lab object or a read-only
// all-context verification object. No writer selection or backup events.
func openADContextRequester(context uintptr) (*adCopyRequester, error) {
	if context != vssContextNoWriters && context != 0xffffffff {
		return nil, fmt.Errorf("unsupported lab/query requester context")
	}
	dir, err := systemDirectory()
	if err != nil { return nil, err }
	create := syscall.NewLazyDLL(filepath.Join(dir, "vssapi.dll")).NewProc("CreateVssBackupComponentsInternal")
	if err := create.Find(); err != nil { return nil, err }
	r := &adCopyRequester{snapshots: map[string]syscall.GUID{}}
	hr, _, _ := create.Call(uintptr(unsafe.Pointer(&r.backup)))
	runtime.KeepAlive(r)
	if err := vssOK("Create context requester", hr); err != nil { return nil, err }
	if r.backup == nil || r.backup.vtable == nil { return nil, fmt.Errorf("null context requester") }
	if err := vssOK("Initialize context requester", r.call(vssInitializeForBackup, 0)); err != nil {
		r.backup.release()
		return nil, err
	}
	if hr := r.call(vssSetContext, context); uint32(hr) != 0 {
		r.backup.release()
		return nil, fmt.Errorf("Set requester context HRESULT 0x%08x", uint32(hr))
	}
	return r, nil
}

func validateADNoWriterFixtureVolumes(volumes []string) error {
	if len(volumes) != 2 {
		return fmt.Errorf("no-writer lab fixture requires exactly two reviewed volumes")
	}
	return validateADSnapshotVolumes(volumes)
}

// runADNoWriterFixture always releases the requester, attempts only owned
// cleanup, then queries the exact IDs on an independent all-context object.
// Success requires the entire lifecycle, not merely a creation HRESULT.
func runADNoWriterFixture(ops adNoWriterFixtureOps, volumes []string, recordIDs func([]ADCopySnapshot) error) (out ADNoWriterSnapshotFixtureResult, err error) {
	out = initialADNoWriterFixture()
	defer func() {
		var abortErr, cleanupErr, verifyErr error
		// Abort an unfinished set on the no-writers requester, as required
		// by the VSS lifecycle. No participating writers were selected.
		// https://learn.microsoft.com/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-abortbackup
		if err != nil && (out.Stage == "definition_attempted" || out.Stage == "definition_observed" || out.Stage == "snapshot_attempted") {
			abortErr = ops.abortIncomplete()
		}
		if len(out.Defined) != 0 {
			cleanupErr = ops.deleteOwned()
			out.CleanupState = "owned_cleanup_failed"
			if cleanupErr == nil {
				out.CleanupState = "owned_cleanup_calls_succeeded"
			}
		}
		ops.release()
		if len(out.Defined) != 0 {
			verifyErr = ops.verifyAbsent(out.Defined)
			out.AbsenceState = "owned_snapshot_absence_unverified"
			if verifyErr == nil {
				out.AbsenceState = "owned_snapshot_absence_observed_after_release"
			}
		}
		err = errors.Join(err, abortErr, cleanupErr, verifyErr)
		if err == nil && out.Stage == "mappings_observed" &&
			out.CleanupState == "owned_cleanup_calls_succeeded" &&
			out.AbsenceState == "owned_snapshot_absence_observed_after_release" {
			out.State = "no_writer_snapshot_set_fixture_pass"
		}
	}()
	if err = validateADNoWriterFixtureVolumes(volumes); err != nil {
		return out, err
	}
	out.Stage = "definition_attempted"
	out.Defined, err = ops.define(volumes)
	if err != nil {
		return out, err
	}
	if err = validateADCopySnapshotIDs(volumes, out.Defined, false); err != nil {
		return out, err
	}
	out.Stage = "definition_observed"
	if err = recordIDs(out.Defined); err != nil {
		return out, fmt.Errorf("pre-creation identity evidence: %w", err)
	}
	out.Stage = "snapshot_attempted"
	if err = ops.create(); err != nil {
		return out, err
	}
	out.Stage = "snapshot_created"
	out.Members, err = ops.mappings()
	if err != nil {
		return out, err
	}
	if err = validateADNoWriterFixtureMembers(out.Defined, out.Members); err != nil {
		return out, err
	}
	out.Stage = "mappings_observed"
	return out, nil
}

// The common production mapping guard still refuses NO_WRITERS. This
// fixture separately requires that attribute and refuses persistent,
// non-auto-release, client-accessible, transportable/imported/exposed sets.
func (r *adCopyRequester) noWriterFixtureMappings() ([]ADNoWriterSnapshotMember, error) {
	out := []ADNoWriterSnapshotMember{}
	devices := map[string]bool{}
	for volume, id := range r.snapshots {
		m, found, err := r.snapshotProperties(id)
		if err != nil { return out, err }
		if !found { return out, fmt.Errorf("owned lab snapshot missing") }
		if err := validateADSnapshotMappingIdentity(m, r.set, id, volume, len(r.snapshots)); err != nil { return out, err }
		if err := validateADNoWriterAttributes(uint32(m.Attributes)); err != nil { return out, err }
		if devices[m.Device] { return out, fmt.Errorf("duplicate lab shadow device") }
		devices[m.Device] = true
		out = append(out, ADNoWriterSnapshotMember{VolumeGUID: volume, SetID: vssGUID(m.Set),
			SnapshotID: vssGUID(m.Snapshot), ProviderID: vssGUID(m.Provider), Attributes: uint32(m.Attributes), State: m.State})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VolumeGUID < out[j].VolumeGUID })
	return out, nil
}

func validateADNoWriterAttributes(attributes uint32) error {
	// https://learn.microsoft.com/windows/win32/api/vss/ne-vss-vss_volume_snapshot_attributes
	if attributes & 0x10 == 0 || attributes & (0x1|0x4|0x8|0x20|0x80000|0x100000|0x200000) != 0 {
		return fmt.Errorf("unexpected no-writer snapshot attributes %#x", attributes)
	}
	return nil
}

func validateADNoWriterFixtureMembers(ids []ADCopySnapshot, members []ADNoWriterSnapshotMember) error {
	if len(ids) != 2 || len(members) != len(ids) {
		return fmt.Errorf("incomplete lab snapshot mapping")
	}
	want := map[string]ADCopySnapshot{}
	for _, id := range ids { want[id.VolumeGUID] = id }
	for _, member := range members {
		id, ok := want[member.VolumeGUID]
		if !ok || id.SetID != member.SetID || id.SnapshotID != member.SnapshotID || member.State != vssSnapshotCreated {
			return fmt.Errorf("lab snapshot mapping differs from defined identity")
		}
		if _, err := parseADNativeGUID(member.ProviderID); err != nil { return err }
		if err := validateADNoWriterAttributes(member.Attributes); err != nil { return err }
		delete(want, member.VolumeGUID)
	}
	if len(want) != 0 { return fmt.Errorf("missing lab snapshot member") }
	return nil
}
