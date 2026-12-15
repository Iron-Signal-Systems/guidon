// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestNTDSExpirationInterpretation(t *testing.T) {
	// The exact shape/time was corroborated on Server 2016; this fixture
	// tests arithmetic and parsing, not writer or restoration semantics.
	const observed = "ExpirationTime=13457314957;WriterlessRestore=Y"
	got := interpretNTDSBackupMetadata(utf16.Encode([]rune(observed)))
	want := time.Date(2027, time.June, 12, 23, 2, 37, 0, time.UTC)
	if got.FormatState != "observed_format_interpretation_unverified" || !got.ExpirationUTC.Equal(want) || got.WriterlessRestore != "Y" {
		t.Fatalf("corroborated sample interpretation: %+v", got)
	}
	got = parseNTDSMetadataSample("ExpirationTime=265046774399;WriterlessRestore=N")
	if got.ExpirationUTC.Format(time.RFC3339) != "9999-12-31T23:59:59Z" || got.WriterlessRestore != "N" {
		t.Fatalf("upper bound or flag: %+v", got)
	}
	got = parseNTDSMetadataSample("ExpirationTime=1;WriterlessRestore=N")
	if got.ExpirationUTC.Format(time.RFC3339) != "1601-01-01T00:00:01Z" {
		t.Fatalf("lower bound: %+v", got)
	}

	for _, sample := range []string{
		"", "ExpirationTime=;WriterlessRestore=Y", "ExpirationTime=0;WriterlessRestore=Y",
		"ExpirationTime=01;WriterlessRestore=Y", "ExpirationTime=-1;WriterlessRestore=Y",
		"ExpirationTime=+1;WriterlessRestore=Y", "ExpirationTime=1.0;WriterlessRestore=Y",
		"ExpirationTime=265046774400;WriterlessRestore=Y",
		"ExpirationTime=9223372036854775808;WriterlessRestore=Y",
		"ExpirationTime=1;WriterlessRestore=y", "ExpirationTime=1;WriterlessRestore=X",
		"ExpirationTime=1;WriterlessRestore=Y;WriterlessRestore=N",
		"ExpirationTime=1;ExpirationTime=2;WriterlessRestore=Y",
		"WriterlessRestore=Y;ExpirationTime=1", "ExpirationTime=1",
		"ExpirationTime=1;WriterlessRestore=Y ", "ExpirationTime= 1;WriterlessRestore=Y",
		"ExpirationTime=1;WriterlessRestore=Y\x00", "ExpirationTime=１;WriterlessRestore=Y",
		strings.Repeat("x", 257),
	} {
		got := interpretNTDSBackupMetadata(utf16.Encode([]rune(sample)))
		if got.FormatState != "unrecognized_or_malformed" || !got.ExpirationUTC.IsZero() || got.WriterlessRestore != "" {
			t.Fatalf("invalid input %q exposed interpretation: %+v", sample, got)
		}
	}
}
