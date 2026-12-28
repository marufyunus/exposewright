// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package collect holds the two scripts that read a server, and runs them on
// this machine, over SSH or over PowerShell remoting.
package collect

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/marufyunus/exposewright/internal/snap"
)

//go:embed collect.py
var python string

//go:embed collect.ps1
var powershell string

// Python returns the collector for Python 3.
func Python() string { return strings.Replace(python, "@RISKY@", snap.RiskyPattern, 1) }

// PowerShell returns the collector for Windows PowerShell 5.1 and later.
func PowerShell() string {
	return strings.Replace(powershell, "@RISKY@", strings.ReplaceAll(snap.RiskyPattern, "'", "''"), 1)
}

// piped is the PowerShell collector with the mark that ends it.
func piped() string { return PowerShell() + "\n" + endMark + "\n" }

// readScript makes PowerShell read a whole script from its input, up to a line
// that marks its end. The script would be too long for a command line, and the
// SSH server of Windows does not always pass on that the input has ended.
const (
	endMark    = "#exposewright-end"
	readScript = `$ProgressPreference='SilentlyContinue';$b=New-Object Text.StringBuilder;` +
		`while($null -ne ($l=[Console]::In.ReadLine()) -and $l -ne '` + endMark + `'){[void]$b.AppendLine($l)};$s=$b.ToString();`
	runScript = readScript + `& ([scriptblock]::Create($s)) -Out '-'`
)

// limit is how long reading a server may take, with time to type a password.
const limit = 10 * time.Minute

func encoded(script string) string {
	units := utf16.Encode([]rune(script))
	raw := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[2*i:], u)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func powershellCommand() []string {
	return []string{"powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded(runScript)}
}

func run(input string, name string, args ...string) (*snap.Snapshot, error) {
	var out, problems bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(input), &out, &problems
	if err := cmd.Run(); err != nil && !(errors.Is(err, exec.ErrWaitDelay) && out.Len() > 0) {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s gave no answer within %v. Run the script on the server instead: exposewright script", name, limit)
		}
		text := strings.TrimSpace(problems.String())
		if text == "" {
			text = strings.TrimSpace(out.String())
		}
		if len(text) > 600 {
			text = text[len(text)-600:]
		}
		return nil, fmt.Errorf("%s: %w\n%s", name, err, text)
	}
	return snap.Parse(out.Bytes())
}

// Local reads this machine.
func Local() (*snap.Snapshot, error) {
	if runtime.GOOS == "windows" {
		c := powershellCommand()
		return run(piped(), c[0], c[1:]...)
	}
	return run(Python(), "python3", "-", "--out", "-")
}

// asRoot uses sudo where that works without a password, and says nothing
// otherwise. The snapshot tells whether it was enough.
const asRoot = `if [ "$(id -u)" != 0 ] && sudo -n true </dev/null >/dev/null 2>&1; then sudo -n python3 - --out -; else python3 - --out -; fi`

// SSH reads another machine through the ssh program, with its keys, agent and
// settings.
func SSH(host string, port string) (*snap.Snapshot, error) {
	if strings.HasPrefix(host, "-") {
		return nil, errors.New("this is not a host name: " + host)
	}
	base := []string{"-o", "ConnectTimeout=15"}
	if port != "" {
		base = append(base, "-p", port)
	}
	if runtime.GOOS != "windows" { // share one login, so that it asks for a password only once
		if dir, err := os.MkdirTemp("", "ew"); err == nil {
			share := []string{"-o", "ControlPath=" + dir + "/%C"}
			base = append(base, append(share, "-o", "ControlMaster=auto", "-o", "ControlPersist=60")...)
			defer func() {
				exec.Command("ssh", append(share, "-O", "exit", host)...).Run()
				os.RemoveAll(dir)
			}()
		}
	}
	base = append(base, host)
	probe := exec.Command("ssh", append(base, "uname -s")...)
	var problems bytes.Buffer
	probe.Stderr = &problems
	system, err := probe.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 255 || err != nil && exit == nil {
		return nil, fmt.Errorf("ssh to %s did not work: %s", host, strings.TrimSpace(problems.String()))
	}
	// Windows has no uname, or one from Git or Cygwin that says so.
	if name := strings.ToUpper(string(system)); err != nil || strings.Contains(name, "_NT") {
		return run(piped(), "ssh", append(base, strings.Join(powershellCommand(), " "))...)
	}
	return run(Python(), "ssh", append(base, asRoot)...)
}

// WinRM reads another Windows machine through PowerShell remoting. That needs
// Windows on this side too.
func WinRM(host, user string) (*snap.Snapshot, error) {
	if runtime.GOOS != "windows" {
		return nil, errors.New("--winrm uses the PowerShell remoting of Windows, so it works from a Windows machine only.\n" +
			"From here, run the script on the server instead: exposewright script powershell > collect.ps1")
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	login := ""
	if user != "" {
		login = " -Credential (Get-Credential -UserName " + quote(user) + " -Message 'exposewright')"
	}
	script := `$ErrorActionPreference='Stop';` + readScript +
		`Invoke-Command -ComputerName ` + quote(host) + login +
		` -ScriptBlock { param($s) & ([scriptblock]::Create($s)) -Out '-' } -ArgumentList $s`
	args := []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded(script)}
	return run(piped(), "powershell", args...)
}
