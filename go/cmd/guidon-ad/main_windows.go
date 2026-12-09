// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
	"encoding/json"
	"fmt"
	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
	"os"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] != "discover" {
		fmt.Fprintln(os.Stderr, "usage: guidon-ad discover")
		os.Exit(2)
	}
	identity, err := ad.DiscoverLocal()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(identity); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
