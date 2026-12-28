// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/marufyunus/exposewright/internal/check"
)

type painter bool

func (p painter) in(code, text string) string {
	if !p {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func colours(out io.Writer) painter {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("FORCE_COLOR") != "" {
		return true
	}
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return painter(err == nil && info.Mode()&os.ModeCharDevice != 0 && enableColours(f))
}

func indent(text, with string) string {
	return with + strings.ReplaceAll(text, "\n", "\n"+with)
}

// wrap breaks long text between words. Later lines line up with the first.
func wrap(text string, left int) string {
	const width = 96
	var b strings.Builder
	at := left
	for i, w := range strings.Split(text, " ") {
		n := len([]rune(w))
		if i > 0 && at+1+n > width {
			b.WriteString("\n" + strings.Repeat(" ", left))
			at = left
		} else if i > 0 {
			b.WriteString(" ")
			at++
		}
		b.WriteString(w)
		at += n
	}
	return b.String()
}

func printReport(out io.Writer, r *check.Report, compared, short bool) {
	p := colours(out)
	where := "seen from outside only"
	if r.Inside != "" {
		where = "seen from outside and from inside " + r.Inside
		if r.Server != "" {
			where += " (" + r.Server + ")"
		}
	}
	fmt.Fprintf(out, "\n%s, %s\n\n", p.in("1", r.Target), where)
	for _, s := range r.Steps {
		if short {
			break
		}
		sign := p.in("32", "✓")
		if !s.OK {
			sign = p.in("31", "✗")
		}
		fmt.Fprintf(out, "  %s %s\n", sign, s.Text)
	}
	paint := map[string]string{"high": "1;31", "medium": "1;33", "low": "1;36"}
	count := map[string]int{}
	news := 0
	for _, f := range r.Findings {
		count[f.Severity]++
		tag := ""
		if f.New {
			news++
			tag = p.in("1;35", "  new")
		}
		if short {
			fmt.Fprintf(out, "  %s  %s%s\n", p.in(paint[f.Severity], fmt.Sprintf("%-6s", strings.ToUpper(f.Severity))), f.Title, tag)
			if f.Where != "" {
				fmt.Fprintf(out, "          %s\n", p.in("2", f.Where))
			}
			continue
		}
		fmt.Fprintf(out, "\n%s  %s%s\n", p.in(paint[f.Severity], strings.ToUpper(f.Severity)), p.in("1", f.Title), tag)
		if f.Detail != "" {
			fmt.Fprintf(out, "  %s\n", wrap(f.Detail, 2))
		}
		for i, u := range f.URLs {
			if i == 5 {
				fmt.Fprintf(out, "  and %d more\n", len(f.URLs)-i)
				break
			}
			fmt.Fprintf(out, "  %s\n", p.in("4", u))
		}
		if f.Proof != "" {
			fmt.Fprintf(out, "\n  Proof:  %s\n", wrap(f.Proof, 10))
		} else {
			fmt.Fprintf(out, "\n  Proof:  read in the configuration. It does not show from outside\n")
		}
		if f.Cause != "" {
			fmt.Fprintf(out, "  Cause:  %s\n", wrap(f.Cause, 10))
		}
		if f.Where != "" {
			fmt.Fprintf(out, "  Where:  %s\n", f.Where)
		}
		if f.Fix != "" {
			fmt.Fprintf(out, "  Fix:\n%s\n", p.in("32", indent(f.Fix, "    ")))
		}
		fmt.Fprintf(out, "  %s\n", p.in("2", "ID: "+f.ID))
	}
	fmt.Fprintln(out)
	if len(r.Findings) == 0 {
		fmt.Fprintf(out, "%s", p.in("1;32", "Nothing found"))
	} else {
		var parts []string
		for _, level := range []string{"high", "medium", "low"} {
			if count[level] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", count[level], level))
			}
		}
		noun := "problems"
		if len(r.Findings) == 1 {
			noun = "problem"
		}
		fmt.Fprintf(out, "%s: %s", p.in("1", fmt.Sprintf("%d %s", len(r.Findings), noun)), strings.Join(parts, ", "))
		if compared {
			fmt.Fprintf(out, ", of which %d new", news)
		}
	}
	fmt.Fprintf(out, " (%d requests)\n", r.Requests)
	if short && len(r.Findings) > 0 {
		fmt.Fprintln(out, "Run it without --short for the proof, the cause and the fix of each one.")
	}
	if len(r.Notes) > 0 {
		fmt.Fprintf(out, "\nGood to know:\n")
		for _, n := range r.Notes {
			fmt.Fprintf(out, "  - %s\n", wrap(strings.ReplaceAll(n, "\n", " "), 4))
		}
	}
	fmt.Fprintln(out)
}
