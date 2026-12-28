// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package check

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/marufyunus/exposewright/internal/conf"
	"github.com/marufyunus/exposewright/internal/probe"
	"github.com/marufyunus/exposewright/internal/snap"
)

func size(n int64) string {
	switch {
	case n >= 10<<20:
		return fmt.Sprintf("%d MB", n>>20)
	case n >= 10<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

// files asks for every leftover file that lies in a web folder.
func (s *scan) files() {
	type candidate struct {
		url, file string
		entry     snap.Entry
		kind      kind
	}
	var list []candidate
	for _, f := range s.snap.Folders {
		for _, e := range f.Risky {
			k, ok := classify(e)
			if !ok {
				continue
			}
			file := join(f.Path, e.Path)
			for _, u := range s.site.URLs(file) {
				list = append(list, candidate{u, file, e, k})
			}
		}
	}
	if len(list) > 2000 {
		s.note("%d files look private. Only the first 2000 were tested", len(list))
		list = list[:2000]
	}
	open := 0
	each(list, func(c candidate) {
		for _, door := range s.doors() {
			target := escape(c.url)
			proof := ""
			if c.kind.info {
				if r, err := door.Get(target); err == nil && r.Status == 200 && bytes.Contains(r.Body, []byte("PHP Version")) && bytes.Contains(r.Body, []byte("phpinfo")) {
					proof = "GET " + target + " shows the page of phpinfo()"
				}
			} else if ok, _ := same(door, target, c.entry.Mark); ok && c.entry.Size > 0 {
				proof = "GET " + target + " returned 200 and the same file as on the server, " + size(c.entry.Size)
			}
			if proof == "" {
				continue
			}
			cause := s.site.WhyServed(c.url, c.file)
			if c.kind.info {
				cause.Text, cause.Fix = "The page "+c.file+" calls phpinfo()", "Delete the file"
				cause.Pos = conf.Pos{File: c.file}
			}
			s.mu.Lock()
			open++
			s.mu.Unlock()
			verb := "download "
			if c.kind.info {
				verb = "see "
			}
			s.add(Finding{ID: "exposed-file", Severity: c.kind.severity, Title: "Anyone can " + verb + c.kind.what,
				Detail: c.kind.detail, URLs: []string{door.URL(target)}, Proof: proof}, cause)
			return
		}
	})
	switch {
	case len(list) == 0:
		s.step(true, "Private files: none in the web folders")
	case open == 0:
		s.step(true, "Private files: %d in the web folders, and none can be downloaded", len(list))
	default:
		s.step(false, "Private files: %d of %d can be downloaded", open, len(list))
	}
}

var listing = regexp.MustCompile(`(?i)<title>\s*(index of|directory listing)|<h1>index of|\[to parent directory\]|<title>[^<]* - /[^<]*</title>`)

// listings asks for folders that have no start page.
func (s *scan) listings() {
	type candidate struct {
		url, dir string
		names    []string
	}
	var list []candidate
	for _, f := range s.snap.Folders {
		for _, d := range f.Dirs {
			if d.Index || len(d.Names) == 0 {
				continue
			}
			dir := join(f.Path, d.Path)
			for _, u := range s.site.URLs(dir) {
				if len(list) < 200 {
					list = append(list, candidate{strings.TrimSuffix(u, "/") + "/", dir, d.Names})
				}
			}
		}
	}
	open := 0
	each(list, func(c candidate) {
		r, err := s.door.Get(escape(c.url))
		if err != nil || r.Status != 200 || !listing.Match(r.Body) {
			return
		}
		for _, n := range c.names {
			if bytes.Contains(r.Body, []byte(escape(n))) || bytes.Contains(r.Body, []byte(n)) {
				s.mu.Lock()
				open++
				s.mu.Unlock()
				s.add(Finding{ID: "folder-listing", Severity: "medium", Title: "Anyone can list the files in a folder",
					URLs: []string{s.door.URL(escape(c.url))}, Proof: "GET " + escape(c.url) + " shows the file " + n}, s.site.WhyListed(c.url, c.dir))
				return
			}
		}
	})
	if open > 0 {
		s.step(false, "Folders without a start page: %d of %d show their files", open, len(list))
	} else if len(list) > 0 {
		s.step(true, "Folders without a start page: none of %d shows its files", len(list))
	}
}

// variant is another way to write an address.
type variant struct {
	name    string
	path    string
	headers []string
}

func swapCase(p string) string {
	for i := 1; i < len(p); i++ {
		if c := p[i]; c >= 'a' && c <= 'z' {
			return p[:i] + string(c-32) + p[i+1:]
		} else if c >= 'A' && c <= 'Z' {
			return p[:i] + string(c+32) + p[i+1:]
		}
	}
	return p
}

// variants writes an address under a rule in other ways that some servers
// take for the same page.
func variants(target, rule string, r conf.Rule, folds bool) []variant {
	head := strings.TrimSuffix(rule, "/")
	tail := strings.TrimPrefix(target, head)
	list := []variant{
		{"with two slashes", "/" + target, nil},
		{"with a dot in front", "/." + target, nil},
		{"through another folder and back", "/x/.." + target, nil},
		{"with a semicolon", head + ";" + tail, nil},
		{"with a header that names the address", "/", []string{"X-Original-URL", target}},
		{"with a header that names the address", "/", []string{"X-Rewrite-URL", target}},
	}
	if len(head) > 1 {
		list = append(list, variant{"with an encoded letter", "/" + fmt.Sprintf("%%%02x", head[1]) + head[2:] + tail, nil})
	}
	if folds {
		list = append(list, variant{"with a capital letter", swapCase(head) + tail, nil})
	}
	if tail == "" {
		list = append(list, variant{"with a slash at the end", head + "/", nil})
	}
	if r.Has(conf.Net) {
		list = append(list, variant{"with a header that claims to be the server", target, []string{"X-Forwarded-For", "127.0.0.1"}},
			variant{"with a header that claims to be the server", target, []string{"X-Real-IP", "127.0.0.1"}})
	}
	return list
}

// rules tests whether what is meant to be closed really is.
func (s *scan) rules() {
	broken, tested, allowed := 0, 0, 0
	for _, r := range s.site.Rules {
		if len(r.URL) < 2 {
			continue
		}
		var list []sample
		for _, f := range s.snap.Folders {
			for _, d := range f.Dirs {
				if d.Sample == nil || d.Sample.Size == 0 {
					continue
				}
				file := join(f.Path, d.Sample.Path)
				for _, u := range s.site.URLs(file) {
					if _, ok := under(u, r.URL, s.site.Windows); ok && len(list) < 5 && !(r.Exact && u != r.URL) {
						list = append(list, sample{escape(u), file, d.Sample.Mark})
					}
				}
			}
		}
		if len(list) == 0 {
			list = []sample{{escape(r.URL), "", ""}}
		}
		tested++
		for _, x := range list {
			result := s.rule(r, x)
			if result == "allowed" {
				allowed++
			}
			if result == "broken" {
				broken++
				break
			}
			if result == "allowed" {
				break
			}
		}
	}
	if allowed > 0 {
		s.note("%d rule(s) let this machine in because of its address, so they could not be tested from here", allowed)
	}
	if broken > 0 {
		s.step(false, "Closed areas: %d of %d can be opened", broken, tested)
	} else if tested > allowed {
		s.step(true, "Closed areas: %d tested, all stay closed", tested-allowed)
	}
}

func under(p, dir string, fold bool) (string, bool) {
	a, b := p, strings.TrimSuffix(dir, "/")
	if fold {
		a, b = strings.ToLower(a), strings.ToLower(b)
	}
	if a == b {
		return "", true
	}
	return strings.TrimPrefix(a, b+"/"), strings.HasPrefix(a, b+"/")
}

func (s *scan) rule(r conf.Rule, x sample) string {
	what := map[bool]string{true: "a login", false: "a rule"}[r.Has(conf.Login)]
	report := func(door *probe.Client, title, shown, proof string, cause conf.Cause) {
		severity := "high"
		if x.mark == "" {
			severity = "medium"
			proof += ". No file here can prove it, so check that this is the real page"
		}
		s.add(Finding{ID: "open-rule", Severity: severity, Title: title, URLs: []string{door.URL(shown)}, Proof: proof}, cause)
	}
	opened := func(door *probe.Client, path string, headers []string) bool {
		answer, err := door.Do("GET", path, 64<<10, headers...)
		if err != nil || answer.Status != 200 {
			return false
		}
		if x.mark != "" {
			return probe.Mark(answer.Body) == x.mark
		}
		// Without a file to compare, the answer must differ from the start
		// page and from what a made-up address gives in the same form.
		if bytes.Equal(answer.Body, s.home.Body) || bytes.Equal(answer.Body, s.miss.Body) {
			return false
		}
		if path == "/" {
			again, err := door.Do("GET", "/", 64<<10)
			return err == nil && !similar(again.Body, answer.Body)
		}
		control, err := door.Do("GET", strings.Replace(path, strings.TrimPrefix(r.URL, "/")[1:], random(), 1), 64<<10, headers...)
		return err == nil && (control.Status != 200 || !similar(control.Body, answer.Body))
	}
	for i, door := range s.doors() {
		if opened(door, x.url, nil) {
			if r.Has(conf.Net) {
				return "allowed"
			}
			cause := s.site.WhyRuleFails(r, x.url)
			title := "The area " + r.URL + " is open, although " + what + " should close it"
			if i > 0 {
				title = "The area " + r.URL + " is open over http"
				if other, ok := conf.Pick(s.sites, door.Host, door.Port, false); ok && other != s.site {
					cause = conf.Cause{Text: "The http site has no such rule. The one from " + r.Pos.String() + " only counts for https", Pos: other.Pos,
						Fix: "Send http visitors to https, or repeat the rule in the http site"}
				}
			}
			report(door, title, x.url, "GET "+x.url+" returned 200"+proofOf(x), cause)
			return "broken"
		}
	}
	for _, v := range variants(x.url, r.URL, r, s.site.Windows) {
		if opened(s.door, v.path, v.headers) {
			cause := s.site.WhyRuleFails(r, v.path)
			ask := "GET " + v.path
			if len(v.headers) > 0 {
				ask += " with \"" + v.headers[0] + ": " + v.headers[1] + "\""
				cause = conf.Cause{Text: "The server believes a header that any visitor can send", Pos: r.Pos,
					Fix: "Only accept " + v.headers[0] + " from your own proxy, and remove it from all other requests"}
			}
			report(s.door, "The area "+r.URL+" opens "+v.name, v.path, ask+" returned 200"+proofOf(x)+", while GET "+x.url+" is refused", cause)
			return "broken"
		}
	}
	if x.file != "" {
		for _, u := range s.site.URLs(x.file) {
			if _, ok := under(u, r.URL, s.site.Windows); ok {
				continue
			}
			if ok, _ := same(s.door, escape(u), x.mark); ok {
				cause := s.site.WhyRuleFails(r, u)
				for _, m := range s.site.Maps {
					if _, ok := under(u, m.URL, s.site.Windows); ok && m.URL != "/" {
						cause.Text, cause.Pos = "The same folder has a second address here, and the rule from "+r.Pos.String()+" only covers the first", m.Pos
					}
				}
				report(s.door, "The area "+r.URL+" is open through a second address", escape(u), "GET "+escape(u)+" returned 200"+proofOf(x)+", while GET "+x.url+" is refused", cause)
				return "broken"
			}
		}
		for _, other := range s.sites {
			if other == s.site || len(other.Names) == 0 || strings.ContainsAny(other.Names[0], "*~") || other.Matches(s.door.Host) > 0 {
				continue
			}
			for _, u := range other.URLs(x.file) {
				door := s.door.For(other.Names[0])
				if ok, _ := same(door, escape(u), x.mark); ok {
					report(door, "The area "+r.URL+" is open through the site "+other.Names[0], escape(u), "GET "+escape(u)+" on "+other.Names[0]+" returned 200"+proofOf(x),
						conf.Cause{Text: "Both sites use the same folder, and " + other.Names[0] + " has no such rule. The one from " + r.Pos.String() + " only counts for " + s.door.Host, Pos: other.Pos,
							Fix: "Repeat the rule in that site, or give it a folder of its own"})
					return "broken"
				}
			}
		}
	}
	return "closed"
}

func proofOf(x sample) string {
	if x.mark == "" {
		return ""
	}
	return " and the same file as on the server"
}

// similar compares pages loosely, because many carry a time or a token.
func similar(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	x, y := bytes.Fields(a), bytes.Fields(b)
	if len(x) == 0 || len(y) == 0 {
		return len(x) == len(y)
	}
	have := map[string]bool{}
	for _, w := range x {
		have[string(w)] = true
	}
	both := 0
	for _, w := range y {
		if have[string(w)] {
			both++
		}
	}
	return both*10 >= len(y)*9 && len(y)*10 >= len(x)*9
}

// traps tests nginx aliases that let visitors step out of the folder. The
// proof goes out of the folder and back into it, so it only ever reads a file
// that is public anyway.
func (s *scan) traps() {
	for _, t := range s.site.Traps {
		proven := false
		for _, f := range s.snap.Folders {
			for _, d := range f.Dirs {
				if d.Sample == nil || proven {
					continue
				}
				file := join(f.Path, d.Sample.Path)
				if !strings.HasPrefix(file, t.Dir+"/") {
					continue
				}
				target := t.Location + "../" + path.Base(t.Dir) + escape(strings.TrimPrefix(file, t.Dir))
				if ok, _ := same(s.door, target, d.Sample.Mark); ok {
					proven = true
					s.add(Finding{ID: "alias-trap", Severity: "high", Title: "Visitors can step out of the folder behind " + t.Location,
						Detail: "They can download anything in " + path.Dir(t.Dir),
						URLs:   []string{s.door.URL(target)}, Proof: "GET " + target + " went up one folder and back, and returned the same file as on the server"},
						conf.Cause{Text: "The location has no slash at its end, but the alias has one", Pos: t.Pos, Fix: "location " + t.Location + "/ {"})
				}
			}
		}
		if !proven {
			s.note("%s has an alias with a slash and a location without one, which can let visitors step out of the folder. No file was there to prove it", t.Pos)
		}
	}
}

// around looks for ways to the server that avoid what is in front of it.
func (s *scan) around() {
	origin := s.Origin
	if origin == "" && s.front {
		for _, a := range s.snap.Addresses {
			if isPublic(a) && (origin == "" || strings.Contains(origin, ":")) {
				origin = a
			}
		}
	}
	if origin != "" && origin != s.door.Address {
		direct := *s.door
		direct.Address = origin
		open := false
		for _, x := range s.samples(s.site, 5) {
			if ok, _ := same(&direct, x.url, x.mark); ok {
				open = true
				s.add(Finding{ID: "origin-open", Severity: "high", Title: "The server also answers directly, past what is in front of it",
					Detail: "Attackers can skip the firewall and limits of the proxy or CDN at " + s.door.Address,
					URLs:   []string{direct.URL(x.url)}, Proof: "GET " + x.url + " at " + origin + " returned the same file as on the server"},
					conf.Cause{Text: "The server accepts web visitors from any address", Pos: s.site.Pos, Fix: "In the firewall of the server, allow port " + strconv.Itoa(s.door.Port) + " only from the addresses of your proxy or CDN"})
				break
			}
		}
		if !open {
			s.step(true, "Way around the proxy: %s does not hand out the site directly", origin)
		}
	}
	where := s.door.Address
	if s.front {
		where = origin
	}
	if where == "" {
		return
	}
	seen := map[int]bool{}
	open := 0
	for _, b := range s.site.Backends {
		if seen[b.Port] || b.Port == s.door.Port || b.Port == 80 || b.Port == 443 || !(s.isHere(b.Host)) {
			continue
		}
		seen[b.Port] = true
		wide := false
		for _, l := range s.snap.Listeners {
			ip := net.ParseIP(l.Address)
			wide = wide || l.Port == b.Port && ip != nil && !ip.IsLoopback()
		}
		if !wide {
			continue
		}
		direct := &probe.Client{Address: where, Port: b.Port, Host: s.door.Host, Timeout: s.door.Timeout, Limit: s.door.Limit}
		if r, err := direct.Get("/"); err == nil {
			open++
			s.add(Finding{ID: "backend-open", Severity: "high", Title: "The program behind the site can be reached directly on port " + strconv.Itoa(b.Port),
				Detail: "Logins, limits and rules of the web server do not count there",
				URLs:   []string{direct.URL("/")}, Proof: fmt.Sprintf("GET / on port %d returned %d", b.Port, r.Status)},
				conf.Cause{Text: "The web server passes requests to port " + strconv.Itoa(b.Port) + ", and the program there listens on all addresses", Pos: b.Pos,
					Fix: "Let the program listen on 127.0.0.1 only, or close the port in the firewall"})
		}
	}
	if len(seen) > 0 && open == 0 {
		s.step(true, "Programs behind the site: none can be reached directly")
	} else if open > 0 {
		s.step(false, "Programs behind the site: %d can be reached directly", open)
	}
}

func (s *scan) isHere(host string) bool {
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback() || strings.EqualFold(host, s.snap.Host) {
		return true
	}
	return contains(s.snap.Addresses, host)
}

var forgotten = regexp.MustCompile(`(?i)(^|[.-])(test|dev|devel|staging|stage|old|beta|demo|backup|bak|tmp|temp|uat|qa|admin|phpmyadmin|pma|internal|intranet)\d*([.-]|$)`)

// others looks for sites on the server that nobody may remember.
func (s *scan) others() {
	if s.front && s.Origin == "" {
		return
	}
	type candidate struct {
		name string
		site *conf.Site
	}
	var list []candidate
	seen := map[string]bool{}
	for _, x := range s.sites {
		if x == s.site || len(x.Names) == 0 || x.Matches(s.door.Host) > 0 || !x.On(s.door.Port, s.door.TLS) {
			continue
		}
		name := x.Names[0]
		if !seen[name] && !strings.ContainsAny(name, "*~$") && !strings.HasPrefix(name, ".") && len(list) < 100 {
			seen[name] = true
			list = append(list, candidate{name, x})
		}
	}
	count := 0
	each(list, func(c candidate) {
		r, err := s.door.For(c.name).Get("/")
		if err != nil || r.Status >= 400 && r.Status != 401 || r.Status >= 300 && r.Status < 400 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
		defer cancel()
		found, _ := net.DefaultResolver.LookupHost(ctx, c.name)
		why := ""
		if len(found) == 0 {
			why = "The name has no address in DNS, but asking the server for it is enough"
		} else if forgotten.MatchString(c.name) {
			why = "By its name it is not meant for the public"
		} else {
			return
		}
		s.mu.Lock()
		count++
		s.mu.Unlock()
		s.add(Finding{ID: "forgotten-site", Severity: "medium", Title: "The site " + c.name + " answers to anyone", Detail: why,
			URLs: []string{s.door.For(c.name).URL("/")}, Proof: fmt.Sprintf("GET / with the name %s returned %d", c.name, r.Status)},
			conf.Cause{Text: "The site is set up here", Pos: c.site.Pos, Fix: "Remove the site if nobody needs it. Otherwise limit it to your own addresses"})
	})
	if len(list) > 0 {
		s.step(count == 0, "Other sites on this server: %d, of which %d should not answer", len(list), count)
	}
}

// extras confirms problems that the configuration suggests.
func (s *scan) extras() {
	for _, x := range s.site.Extras() {
		if ip := net.ParseIP(s.door.Address); x.Limited && (s.Local || ip != nil && ip.IsLoopback()) {
			continue // this machine is one of those that may see it
		}
		f := Finding{ID: x.ID, Severity: x.Severity, Title: x.Title, Detail: x.Detail}
		if x.URL != "" {
			r, err := s.door.Get(x.URL)
			if err != nil || !bytes.Contains(r.Body, []byte(x.Sign)) {
				continue
			}
			f.URLs, f.Proof = []string{s.door.URL(x.URL)}, "GET "+x.URL+" shows \""+x.Sign+"\""
		}
		s.add(f, x.Cause)
	}
	if s.site.Kind == "iis" && s.snap.Windows["8.3 names"] == "0" {
		s.add(Finding{ID: "short-names", Severity: "low", Title: "Windows makes short names for all files",
			Detail: "With names like BACKUP~1.ZIP, attackers can guess files that nothing links to"},
			conf.Cause{Text: "NtfsDisable8dot3NameCreation is 0", Pos: conf.Pos{File: `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem`},
				Fix: "fsutil 8dot3name set 1\nThis counts for new files only. Copy the web folder to give existing files new names"})
	}
}
