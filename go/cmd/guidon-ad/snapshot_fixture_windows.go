// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/recovery"
)

// The explicit acknowledgment prevents an ordinary discovery invocation
// from creating snapshots. It is a lab operator action, not a signed Job.
func runSystemStateSnapshotFixtureCLI(args []string) int {
	f := flag.NewFlagSet("vss-system-state-snapshot-fixture", flag.ContinueOnError)
	host := f.String("expected-host", "", "operator-reviewed lab hostname")
	a := f.String("expected-volume-a", "", "first exact reviewed critical volume GUID root")
	b := f.String("expected-volume-b", "", "second exact reviewed critical volume GUID root")
	evidence := f.String("evidence-file", "", "new local absolute JSON identity evidence path")
	confirm := f.Bool("confirm-no-writer-snapshot-test", false, "explicitly allow temporary lab snapshots")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || !*confirm ||
		*host == "" || *a == "" || *b == "" || !validLabEvidencePath(*evidence) {
		fmt.Fprintln(os.Stderr, "explicit lab confirmation, host, both volume GUIDs and new local evidence path required")
		return 2
	}
	// Refuse any existing evidence file; O_EXCL also closes the race at
	// creation. A prior interrupted lab transcript must not be overwritten.
	if _, err := os.Lstat(*evidence); !os.IsNotExist(err) {
		fmt.Fprintln(os.Stderr, "lab evidence path already exists or cannot be checked")
		return 2
	}
	out, err := recovery.RunADSystemStateSnapshotFixture(*host, []string{*a, *b}, func(ids []ad.ADCopySnapshot) error {
		return recordLabSnapshotIDs(*evidence, ids)
	})
	// Report known IDs, stage and cleanup outcome even when execution fails.
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if encodeErr := enc.Encode(out); encodeErr != nil {
		err = errors.Join(err, encodeErr)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func validLabEvidencePath(path string) bool {
	// Require an ordinary fully qualified local drive path, not UNC,
	// device paths, drive-relative paths or an ambiguous normalized path.
	volume := filepath.VolumeName(path)
	return len(path) > 3 && filepath.IsAbs(path) && len(volume) == 2 && volume[1] == ':' &&
		filepath.IsLocal(path[3:]) &&
		filepath.Clean(path) == path && filepath.Ext(path) == ".json" &&
		((volume[0] >= 'A' && volume[0] <= 'Z') || (volume[0] >= 'a' && volume[0] <= 'z'))
}

// File contents are synchronized and closed before DoSnapshotSet. This
// operator-owned lab evidence has no signed custody or directory durability
// claim. Keep even partial evidence on errors; never overwrite or delete it.
func recordLabSnapshotIDs(path string, ids []ad.ADCopySnapshot) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(ids)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
