// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"strconv"
	"strings"
	"time"
)

const (
	// Seconds between 1601-01-01 UTC and the Unix epoch. The unit and epoch
	// are corroborated by a Server 2016 lab observation, not a published
	// Microsoft contract for this private writer metadata string.
	ntdsUnixEpochOffsetSeconds = 11644473600
	// End of year 9999, the largest timestamp representable in RFC3339.
	ntdsMaxExpirationSeconds = 265046774399
)

// NTDSMetadataInterpretation is a non-authorizing interpretation of the
// narrowly observed NTDS metadata grammar. Zero fields never imply success.
type NTDSMetadataInterpretation struct {
	FormatState       string
	ExpirationUTC     time.Time
	WriterlessRestore string
}

// interpretNTDSBackupMetadata recognizes only the exact observed field
// order/spelling and canonical decimal seconds. It does not know the
// source writer's implementation, time authority, or restore eligibility.
// Microsoft documents the presence and purpose, not this encoding:
// https://learn.microsoft.com/windows/win32/vss/in-box-vss-writers
// https://learn.microsoft.com/windows/win32/api/vswriter/nf-vswriter-ivsscomponent-getbackupmetadata
func interpretNTDSBackupMetadata(units []uint16) NTDSMetadataInterpretation {
	return parseNTDSMetadataSample(boundedNTDSMetadataSample(units))
}

// parseNTDSMetadataSample permits no additional fields, duplicate keys,
// signs, leading zeros, whitespace, or out-of-range times. An unknown
// format is not a verified corruption finding or permission to restore.
func parseNTDSMetadataSample(sample string) NTDSMetadataInterpretation {
	const prefix = "ExpirationTime="
	const separator = ";WriterlessRestore="
	bad := NTDSMetadataInterpretation{FormatState: "unrecognized_or_malformed"}
	if len(sample) == 0 || len(sample) > 256 || !strings.HasPrefix(sample, prefix) {
		return bad
	}
	decimal, flag, ok := strings.Cut(strings.TrimPrefix(sample, prefix), separator)
	if !ok || (flag != "Y" && flag != "N") || len(decimal) == 0 || len(decimal) > 12 || decimal[0] == '0' {
		return bad
	}
	for _, c := range []byte(decimal) {
		if c < '0' || c > '9' {
			return bad
		}
	}
	seconds, err := strconv.ParseInt(decimal, 10, 64)
	if err != nil || seconds > ntdsMaxExpirationSeconds {
		return bad
	}
	return NTDSMetadataInterpretation{
		FormatState:       "observed_format_interpretation_unverified",
		ExpirationUTC:     time.Unix(seconds-ntdsUnixEpochOffsetSeconds, 0).UTC(),
		WriterlessRestore: flag,
	}
}
