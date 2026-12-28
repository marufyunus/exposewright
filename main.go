// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Command exposewright finds what strangers can get from your web server.
package main

import (
	_ "embed"
	"os"
	"strings"

	"github.com/marufyunus/exposewright/internal/cli"
)

//go:embed VERSION
var version string

func main() {
	version := strings.TrimSpace(version)
	if len(os.Args) == 1 {
		if info, err := os.Stdin.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			os.Exit(cli.Guide(os.Stdin, version, os.Stdout, os.Stderr))
		}
	}
	os.Exit(cli.Main(os.Args[1:], version, os.Stdout, os.Stderr))
}
