// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADSnapshotFixtureEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identities.json")
	if !validLabEvidencePath(path) { t.Fatal("local evidence path refused") }
	for _, bad := range []string{"relative.json", `C:relative.json`, `\\server\share\evidence.json`, `C:\test\file:stream.json`, `C:\test\NUL.json`} {
		if validLabEvidencePath(bad) { t.Fatalf("invalid evidence path accepted: %q", bad) }
	}
	if err := recordLabSnapshotIDs(path, []ad.ADCopySnapshot{{SnapshotID: "fixture"}}); err != nil { t.Fatal(err) }
	before, err := os.ReadFile(path)
	if err != nil { t.Fatal(err) }
	if err := recordLabSnapshotIDs(path, nil); err == nil { t.Fatal("existing evidence overwritten") }
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) { t.Fatal("existing evidence changed") }
}
