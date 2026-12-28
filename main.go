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
	os.Exit(cli.Main(os.Args[1:], strings.TrimSpace(version), os.Stdout, os.Stderr))
}
