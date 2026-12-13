// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/recovery"
)

func main() {
	const usage = "usage: guidon-ad discover|topology|metadata|vss-writers|vss-components|vss-scope|vss-ad-selection|vss-ad-plan|vss-ad-boundaries|vss-ad-files|ad-services"
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var result any
	var err error
	switch os.Args[1] {
	case "discover":
		result, err = ad.DiscoverLocal()
	case "topology":
		result, err = ad.DiscoverTopology()
	case "metadata":
		result, err = ad.DiscoverRecoveryMetadata()
	case "vss-writers":
		result, err = ad.DiscoverVSSWriters()
	case "vss-components":
		result, err = ad.DiscoverVSSComponents()
	case "vss-scope":
		result, err = recovery.InspectADWriterScope()
	case "vss-ad-selection":
		var inventory ad.VSSInventory
		inventory, err = ad.DiscoverVSSComponents()
		if err == nil {
			result, err = ad.SelectADWriterCandidates(inventory)
		}
	case "vss-ad-plan":
		result, err = recovery.InspectADRecoveryScopeCandidate()
	case "vss-ad-boundaries":
		result, err = recovery.InspectADRecoveryBoundaries()
	case "vss-ad-files":
		result, err = recovery.InspectADFilePreview()
	case "ad-services":
		result, err = recovery.InspectADDirectoryServices()
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
