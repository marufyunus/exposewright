// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"syscall"
)

// enableColours asks an older Windows console to understand colour codes.
func enableColours(f *os.File) bool {
	kernel := syscall.NewLazyDLL("kernel32.dll")
	kernel.NewProc("SetConsoleOutputCP").Call(65001)
	var mode uint32
	if syscall.GetConsoleMode(syscall.Handle(f.Fd()), &mode) != nil {
		return false
	}
	const terminal = 4
	ok, _, _ := kernel.NewProc("SetConsoleMode").Call(f.Fd(), uintptr(mode|terminal))
	return ok != 0
}
