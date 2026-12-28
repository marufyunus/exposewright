// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package conf reads nginx, Apache and IIS configuration into one model, and
// explains which setting is behind something seen from outside.
package conf

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"strings"

	"github.com/marufyunus/exposewright/internal/snap"
)

// Pos is a place in a configuration file.
type Pos struct {
	File string
	Line int
}

func (p Pos) String() string {
	if p.File == "" {
		return ""
	}
	if p.Line == 0 {
		return p.File
	}
	return fmt.Sprintf("%s line %d", p.File, p.Line)
}

// Bind is an address and port where a site answers.
type Bind struct {
	Address string
	Port    int
	TLS     bool
	Default bool
}

// Map says which folder is behind a URL prefix.
type Map struct {
	URL string // "/" or "/files", without a slash at the end
	Dir string // with forward slashes
	Pos Pos
}

// The kinds of rules that keep visitors out.
const (
	Login = "login"
	Net   = "address"
	Deny  = "deny"
)

// Rule keeps visitors away from everything under a URL.
type Rule struct {
	URL   string
	Kinds []string
	Pos   Pos
	Exact bool
}

func (r Rule) Has(kind string) bool {
	for _, k := range r.Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// Backend is a program that the web server passes requests to.
type Backend struct {
	Host string
	Port int
	Pos  Pos
}

// Header is a response header that the configuration asks for.
type Header struct {
	Name, Value string
	Pos         Pos
}

// Trap is an nginx alias that lets visitors step out of its folder.
type Trap struct {
	Location, Dir string
	Pos           Pos
}

// Cause explains a finding. Fix holds lines to add or change.
type Cause struct {
	Text string
	Pos  Pos
	Fix  string
}

// Site is one virtual host.
type Site struct {
	Kind     string
	Label    string
	Names    []string
	Binds    []Bind
	Maps     []Map
	Rules    []Rule
	Backends []Backend
	Headers  []Header
	Traps    []Trap
	Pos      Pos
	Windows  bool

	engine engine
}

// engine is what differs between the web servers.
type engine interface {
	whyServed(s *Site, url, file string) Cause
	whyListed(s *Site, url, dir string) Cause
	whyRuleFails(s *Site, r Rule, url string) Cause
	whyNoHeader(s *Site, h Header, url string) Cause
	headerFix(s *Site, name, value string) string
	tlsFix(s *Site) Cause
	extra(s *Site) []Extra
}

// Extra is a problem that shows in the configuration alone. When URL and Sign
// are set it can be confirmed from outside as well.
type Extra struct {
	ID, Severity, Title string
	Detail              string
	Cause               Cause
	URL, Sign           string
	Limited             bool // only some addresses may see it
}

func (s *Site) WhyServed(url, file string) Cause       { return s.engine.whyServed(s, url, file) }
func (s *Site) WhyListed(url, dir string) Cause        { return s.engine.whyListed(s, url, dir) }
func (s *Site) WhyRuleFails(r Rule, url string) Cause  { return s.engine.whyRuleFails(s, r, url) }
func (s *Site) WhyNoHeader(h Header, url string) Cause { return s.engine.whyNoHeader(s, h, url) }
func (s *Site) HeaderFix(name, value string) string    { return s.engine.headerFix(s, name, value) }
func (s *Site) TLSFix() Cause                          { return s.engine.tlsFix(s) }
func (s *Site) Extras() []Extra                        { return s.engine.extra(s) }

// Name gives a name to call the site by.
func (s *Site) Name() string {
	if s.Label != "" {
		return s.Label
	}
	if len(s.Names) > 0 {
		return s.Names[0]
	}
	return "the default site"
}

// Matches says how well a site fits a host name: 0 is not at all.
func (s *Site) Matches(host string) int {
	host, best := strings.ToLower(host), 0
	for _, n := range s.Names {
		n, score := strings.ToLower(n), 0
		switch {
		case n == host:
			score = 4
		case strings.HasPrefix(n, "*.") && strings.HasSuffix(host, n[1:]),
			strings.HasPrefix(n, ".") && (strings.HasSuffix(host, n) || host == n[1:]):
			score = 3
		case strings.HasSuffix(n, ".*") && strings.HasPrefix(host, n[:len(n)-1]):
			score = 2
		case strings.HasPrefix(n, "~"):
			if re, err := regexp.Compile("(?i)" + n[1:]); err == nil && re.MatchString(host) {
				score = 1
			}
		}
		if score > best {
			best = score
		}
	}
	return best
}

func (s *Site) hasPort(port int, tls bool) int {
	best := 0
	for _, b := range s.Binds {
		if b.Port == port && b.TLS == tls {
			best = 2
		} else if b.TLS == tls && best == 0 {
			best = 1
		}
	}
	return best
}

// On says if the site answers on a port.
func (s *Site) On(port int, tls bool) bool { return s.hasPort(port, tls) == 2 }

// Pick returns the site that answers for a host name, and whether the name is
// really configured rather than caught by a default site.
func Pick(sites []*Site, host string, port int, tls bool) (*Site, bool) {
	var best *Site
	score := 0
	for _, s := range sites {
		if m, p := s.Matches(host), s.hasPort(port, tls); m > 0 && 10*m+p > score {
			best, score = s, 10*m+p
		}
	}
	if best != nil {
		return best, true
	}
	score = -1
	for _, s := range sites {
		p := 2 * s.hasPort(port, tls)
		for _, b := range s.Binds {
			if b.Default && b.TLS == tls {
				p++
			}
		}
		if len(s.Names) == 0 {
			p++
		}
		if p > score {
			best, score = s, p
		}
	}
	return best, false
}

// URLs returns where a file in a folder can be reached, before any rule.
func (s *Site) URLs(file string) []string {
	var found []string
	seen := map[string]bool{}
	for _, m := range s.Maps {
		if rest, ok := within(file, m.Dir, s.Windows); ok {
			url := strings.TrimSuffix(m.URL, "/") + "/" + rest
			if !seen[url] {
				seen[url] = true
				found = append(found, url)
			}
		}
	}
	return found
}

// FileOf returns the file behind a URL, from the longest mapping.
func (s *Site) FileOf(url string) string {
	best, file := -1, ""
	for _, m := range s.Maps {
		if rest, ok := within(url, strings.TrimSuffix(m.URL, "/"), s.Windows); ok && len(m.URL) > best {
			best, file = len(m.URL), strings.TrimSuffix(m.Dir, "/")+"/"+rest
		}
	}
	return strings.TrimSuffix(file, "/")
}

// within returns the part of p below dir.
func within(p, dir string, fold bool) (string, bool) {
	p, dir = strings.TrimSuffix(p, "/"), strings.TrimSuffix(dir, "/")
	a, b := p, dir
	if fold {
		a, b = strings.ToLower(p), strings.ToLower(dir)
	}
	if a == b {
		return "", true
	}
	if strings.HasPrefix(a, b+"/") {
		return p[len(dir)+1:], true
	}
	return "", false
}

// slashes makes paths comparable across systems.
func slashes(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

// Slashes makes a path comparable across systems.
func Slashes(p string) string { return slashes(p) }

func isAbs(p string) bool {
	return strings.HasPrefix(p, "/") || len(p) > 2 && p[1] == ':'
}

func absolute(p, base string) string {
	if p = slashes(p); !isAbs(p) {
		p = path.Join(slashes(base), p)
	}
	return p
}

// Load reads all sites of all servers in a snapshot. When some servers run
// and others don't, only those that run count.
func Load(s *snap.Snapshot) (sites []*Site, notes []string) {
	running := false
	for _, v := range s.Servers {
		running = running || v.Running
	}
	for i := range s.Servers {
		v := &s.Servers[i]
		if running && !v.Running {
			notes = append(notes, v.Kind+" is installed but not running, so its configuration was left out")
			continue
		}
		var more []*Site
		var said []string
		switch v.Kind {
		case "nginx":
			more, said = loadNginx(s, v)
		case "apache":
			more, said = loadApache(s, v)
		case "iis":
			more, said = loadIIS(s, v)
		}
		for _, m := range more {
			m.Windows = s.OS == "windows"
		}
		sites = append(sites, more...)
		notes = append(notes, said...)
	}
	return sites, notes
}

func fold(windows bool, p string) string {
	if windows {
		return strings.ToLower(p)
	}
	return p
}

func isLoopback(host string) bool {
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// denyExt builds the pattern that keeps the usual leftovers private.
const leftovers = `bak|backup|old|orig|save|swp|sql|dump|log|key|pem|pfx|inc|conf|ini`
