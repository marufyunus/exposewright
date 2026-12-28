// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import "os"

func enableColours(*os.File) bool { return true }
