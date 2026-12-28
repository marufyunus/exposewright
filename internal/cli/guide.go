// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"
)

// Guide asks for what a scan needs, runs it, and shows the command for next
// time.
func Guide(in io.Reader, version string, out, problems io.Writer) int {
	lines := bufio.NewReader(in)
	ended := false
	ask := func(question string) string {
		fmt.Fprint(out, question+" ")
		text, err := lines.ReadString('\n')
		ended = ended || err != nil
		return strings.TrimSpace(text)
	}
	defer func() {
		if runtime.GOOS == "windows" && !ended { // the window closes at once after a double click
			ask("\nPress Enter to close.")
		}
	}()
	fmt.Fprint(out, "\nexposewright finds what strangers can get from your web server, and which\nsetting to change. It changes nothing.\n\n")
	site := ""
	for site == "" {
		if site = ask("Which website? (such as example.com)"); ended && site == "" {
			return 2
		}
	}

	type choice struct {
		text string
		args func() []string // nil ends the guide
	}
	var choices []choice
	if files, _ := filepath.Glob("exposewright-*.json"); len(files) > 0 {
		name := files[len(files)-1]
		choices = append(choices, choice{"Use " + name + ", which is in this folder", func() []string { return []string{name} }})
	}
	choices = append(choices, choice{"Over SSH", func() []string { return []string{ask("Which login? (such as admin@web1)")} }})
	if runtime.GOOS == "windows" {
		choices = append(choices, choice{"Over PowerShell remoting (WinRM)", func() []string { return []string{"--winrm", ask("Which server?")} }})
	}
	save := func(kind string) func() []string {
		return func() []string {
			fmt.Fprintln(out)
			script([]string{kind}, out, problems)
			return nil
		}
	}
	choices = append(choices,
		choice{"It is this machine", func() []string { return []string{"--local"} }},
		choice{"Windows server without remote access: give me a script to run there", save("powershell")},
		choice{"Other server without remote access: give me a script to run there", save("python")},
		choice{"Not at all, look from outside only", func() []string { return []string{} }})

	fmt.Fprint(out, "\nHow can I read the server behind it?\n\n")
	for i, c := range choices {
		fmt.Fprintf(out, "  %d  %s\n", i+1, c.text)
	}
	fmt.Fprintln(out)
	for {
		answer, n := ask("Number:"), 0
		fmt.Sscan(answer, &n)
		if n < 1 || n > len(choices) {
			if ended {
				return 2
			}
			continue
		}
		more := choices[n-1].args()
		if more == nil {
			return 0
		}
		args := append([]string{site}, more...)
		code := Main(args, version, out, problems)
		fmt.Fprintf(out, "Next time, this does the same:\n\n  exposewright %s\n", strings.Join(args, " "))
		return code
	}
}
