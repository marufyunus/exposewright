// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package cli is the command line of exposewright.
package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/marufyunus/exposewright/internal/check"
	"github.com/marufyunus/exposewright/internal/collect"
	"github.com/marufyunus/exposewright/internal/probe"
	"github.com/marufyunus/exposewright/internal/snap"
)

const usage = `exposewright finds what strangers can get from your web server, proves it,
and names the setting to change. It works with nginx, Apache and IIS.

  exposewright                                 asks you what it needs

  exposewright example.com admin@web1          read the server over SSH
  exposewright example.com exposewright-WEB1.json
                                               use the file from a script
  exposewright example.com --local             the server is this machine
  exposewright example.com --winrm web1        PowerShell remoting, from Windows
  exposewright example.com                     look from outside only

  exposewright script powershell               save the script for a Windows server
  exposewright script python                   save the script for any other server

Options:
  --short                only the list of problems
  --json                 print the result as JSON
  --port N               SSH port
  --user name            ask for the password of this user (with --winrm)
  --address IP           connect here instead of looking up the name
  --origin IP            public address of the server behind a proxy or CDN
  --rate N               most requests per second (default 20)
  --timeout 10s          how long to wait for each answer
  --ignore ID            leave out a finding, by its ID or address; can be repeated
  --fail-on LEVEL        exit with 1 only from this level: low, medium, high
  --baseline old.json    mark what is new since an earlier --json result
  --fail-on-new          exit with 1 only for new findings (with --baseline)

Exit codes: 0 nothing found, 1 problems found, 2 it did not work.

Only test servers that are yours, or that you may test.
`

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

// Main runs the program and returns its exit code.
func Main(args []string, version string, out, problems io.Writer) int {
	probe.Agent = "exposewright/" + version
	fail := func(err error) int {
		fmt.Fprintln(problems, "exposewright:", err)
		return 2
	}
	if len(args) == 0 {
		fmt.Fprint(problems, usage)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return 0
	case "version", "--version":
		fmt.Fprintln(out, "exposewright", version)
		return 0
	case "script":
		return script(args[1:], out, problems)
	case "check":
		args = args[1:]
	default:
		if !strings.HasPrefix(args[0], "-") && !strings.ContainsAny(args[0], ".:") {
			return fail(fmt.Errorf("%q is neither a website nor a command. Run exposewright help", args[0]))
		}
	}

	f := flag.NewFlagSet("check", flag.ContinueOnError)
	f.SetOutput(problems)
	f.Usage = func() { fmt.Fprint(problems, usage) }
	var ignore list
	via, winrm, local, file := f.String("via", "", ""), f.String("winrm", "", ""), f.Bool("local", false, ""), f.String("snapshot", "", "")
	port, user, short := f.String("port", "", ""), f.String("user", "", ""), f.Bool("short", false, "")
	address, origin, rate := f.String("address", "", ""), f.String("origin", "", ""), f.Int("rate", 20, "")
	timeout, asJSON := f.Duration("timeout", 10*time.Second, ""), f.Bool("json", false, "")
	failOn, baseline, failNew := f.String("fail-on", "low", ""), f.String("baseline", "", ""), f.Bool("fail-on-new", false, "")
	f.Var(&ignore, "ignore", "")
	var words []string
	for rest := args; len(rest) > 0; { // options may come before or after the address
		if err := f.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if rest = f.Args(); len(rest) > 0 {
			words, rest = append(words, rest[0]), rest[1:]
		}
	}
	if len(words) == 2 { // the server, without the name of an option
		if strings.HasSuffix(strings.ToLower(words[1]), ".json") {
			*file, words = words[1], words[:1]
		} else if *via == "" {
			*via, words = words[1], words[:1]
		}
	}
	if len(words) != 1 {
		return fail(fmt.Errorf("give a website and the way to its server, such as: exposewright example.com admin@web1"))
	}
	levels := map[string]int{"low": 1, "medium": 2, "high": 3}
	if levels[*failOn] == 0 {
		return fail(fmt.Errorf("--fail-on takes low, medium or high"))
	}
	if *failNew && *baseline == "" {
		return fail(fmt.Errorf("--fail-on-new needs --baseline"))
	}
	sources := 0
	for _, given := range []bool{*via != "", *winrm != "", *local, *file != ""} {
		if given {
			sources++
		}
	}
	if sources > 1 {
		return fail(fmt.Errorf("use only one of --via, --winrm, --local and --snapshot"))
	}
	if *rate < 1 || *rate > 1000 {
		return fail(fmt.Errorf("--rate takes 1 to 1000"))
	}
	var old *check.Report
	if *baseline != "" {
		raw, err := os.ReadFile(*baseline)
		if err != nil {
			return fail(err)
		}
		old = &check.Report{}
		if err := json.Unmarshal(raw, old); err != nil {
			return fail(fmt.Errorf("%s is not a result from --json: %w", *baseline, err))
		}
	}

	var inside *snap.Snapshot
	var err error
	if !*asJSON && *via+*winrm != "" {
		fmt.Fprintf(problems, "Reading %s ...\n", *via+*winrm)
	}
	switch {
	case *via != "":
		inside, err = collect.SSH(*via, *port)
	case *winrm != "":
		inside, err = collect.WinRM(*winrm, *user)
	case *local:
		inside, err = collect.Local()
	case *file != "":
		inside, err = snap.Load(*file)
	}
	if err != nil {
		return fail(err)
	}
	report, err := check.Run(check.Options{URL: words[0], Address: *address, Origin: *origin, Rate: *rate, Timeout: *timeout, Local: *local, Ignore: ignore}, inside)
	if err != nil {
		return fail(err)
	}
	if old != nil {
		mark(report, old)
	}
	if *asJSON {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		e.SetEscapeHTML(false)
		if err := e.Encode(report); err != nil {
			return fail(err)
		}
	} else {
		printReport(out, report, old != nil, *short)
	}
	for _, x := range report.Findings {
		if levels[x.Severity] >= levels[*failOn] && (!*failNew || x.New) {
			return 1
		}
	}
	return 0
}

// mark finds what an earlier result did not have.
func mark(now, old *check.Report) {
	seen := map[string]bool{}
	for _, f := range old.Findings {
		seen[f.ID+" "+f.Title] = seen[f.ID+" "+f.Title] || len(f.URLs) == 0
		for _, u := range f.URLs {
			seen[f.ID+" "+u] = true
		}
	}
	for i := range now.Findings {
		f := &now.Findings[i]
		if len(f.URLs) == 0 {
			f.New = !seen[f.ID+" "+f.Title]
		}
		for _, u := range f.URLs {
			f.New = f.New || !seen[f.ID+" "+u]
		}
	}
}

// script saves a script and says how to use it.
func script(args []string, out, problems io.Writer) int {
	kind, show := "", false
	for _, a := range args {
		if a == "--print" {
			show = true
		} else {
			kind += a
		}
	}
	name, text := "", ""
	switch kind {
	case "powershell":
		name, text = "collect.ps1", collect.PowerShell()
	case "python":
		name, text = "collect.py", collect.Python()
	default:
		fmt.Fprintln(problems, "exposewright: say which one: exposewright script powershell, or exposewright script python")
		return 2
	}
	if show {
		fmt.Fprint(out, text)
		return 0
	}
	if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
		fmt.Fprintln(problems, "exposewright:", err)
		return 2
	}
	printSteps(out, name)
	return 0
}

func printSteps(out io.Writer, name string) {
	how := "  2. Run it there:\n\n       sudo python3 collect.py\n"
	if name == "collect.ps1" {
		how = "  2. Open PowerShell there as administrator, go to that folder, and run:\n\n       powershell -ExecutionPolicy Bypass -File collect.ps1\n"
	}
	fmt.Fprintf(out, "Saved %s. It only reads, and leaves passwords out.\n\n  1. Copy it to the server.\n%s\n"+
		"  3. Copy the file that it writes (exposewright-<name>.json) back here, and run:\n\n"+
		"       exposewright <your website> exposewright-<name>.json\n", name, how)
}
