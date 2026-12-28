// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package conf

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/marufyunus/exposewright/internal/snap"
)

type apache struct {
	snap    *snap.Snapshot
	conf    *snap.Server
	files   map[string]string
	vars    map[string]string
	base    string
	root    *directive
	modules map[string]bool
	access  []*directive // .htaccess files, as Directory sections
}

// always says which modules are usually built in and never loaded by name.
var builtIn = map[string]bool{"core": true, "so": true, "http": true, "mpm_event": true, "log_config": true, "version": true, "unixd": true, "watchdog": true, "logio": true}

func apacheWords(line string) (words []string) {
	for line = strings.TrimSpace(line); line != ""; line = strings.TrimSpace(line) {
		if q := line[0]; q == '"' || q == '\'' {
			var b strings.Builder
			i := 1
			for ; i < len(line) && line[i] != q; i++ {
				if line[i] == '\\' && i+1 < len(line) && line[i+1] == q {
					i++
				}
				b.WriteByte(line[i])
			}
			words = append(words, b.String())
			line = line[min(i+1, len(line)):]
			continue
		}
		i := strings.IndexAny(line, " \t")
		if i < 0 {
			return append(words, line)
		}
		words = append(words, line[:i])
		line = line[i:]
	}
	return words
}

func (a *apache) expand(s string) string {
	return regexp.MustCompile(`\$\{(\w+)\}`).ReplaceAllStringFunc(s, func(m string) string {
		if v, ok := a.vars[m[2:len(m)-1]]; ok {
			return v
		}
		return m
	})
}

func (a *apache) parse(file, text string, into *directive, depth int) {
	block := into
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		at := i + 1
		line := strings.TrimSpace(lines[i])
		for strings.HasSuffix(line, `\`) && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, `\`) + " " + strings.TrimSpace(lines[i])
		}
		if line == "" || line[0] == '#' {
			continue
		}
		line = a.expand(line)
		if strings.HasPrefix(line, "</") {
			if block != into && block.parent != nil {
				block = block.parent
			}
			continue
		}
		section := strings.HasPrefix(line, "<")
		if section {
			line = strings.TrimSuffix(strings.TrimPrefix(line, "<"), ">")
		}
		words := apacheWords(line)
		if len(words) == 0 {
			continue
		}
		d := &directive{name: strings.ToLower(words[0]), args: words[1:], parent: block, pos: Pos{file, at}}
		if section {
			block.block = append(block.block, d)
			block = d
			continue
		}
		switch d.name {
		case "loadmodule":
			a.modules[strings.TrimSuffix(strings.ToLower(d.arg(0)), "_module")] = true
		case "define":
			a.vars[d.arg(0)] = d.arg(1)
		case "serverroot":
			a.base = slashes(d.arg(0))
		case "include", "includeoptional":
			if depth < 20 {
				a.include(d.arg(0), block, depth)
			}
			continue
		}
		block.block = append(block.block, d)
	}
}

func (a *apache) include(pattern string, into *directive, depth int) {
	pattern = absolute(pattern, a.base)
	var names []string
	for f := range a.files {
		if ok, _ := path.Match(pattern, f); ok || f == pattern || path.Dir(f) == pattern {
			names = append(names, f)
		}
	}
	sort.Strings(names)
	for _, f := range names {
		a.parse(f, a.files[f], into, depth+1)
	}
}

// flatten puts the content of conditional sections in their place, if the
// condition holds.
func (a *apache) flatten(b *directive) {
	var out []*directive
	for _, d := range b.block {
		a.flatten(d)
		holds := true
		switch d.name {
		case "ifmodule":
			name := strings.ToLower(strings.TrimPrefix(d.arg(0), "!"))
			name = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(name, "mod_"), ".c"), "_module")
			holds = (a.modules[name] || builtIn[name]) != strings.HasPrefix(d.arg(0), "!")
		case "ifdefine":
			_, set := a.vars[strings.TrimPrefix(d.arg(0), "!")]
			holds = set != strings.HasPrefix(d.arg(0), "!")
		case "ifversion":
		case "ifdirective", "iffile", "ifsection":
			holds = false
		default:
			out = append(out, d)
			continue
		}
		if holds {
			for _, c := range d.block {
				c.parent = b
				out = append(out, c)
			}
		}
	}
	b.block = out
}

func loadApache(s *snap.Snapshot, v *snap.Server) (sites []*Site, notes []string) {
	a := &apache{snap: s, conf: v, files: map[string]string{}, vars: map[string]string{}, base: slashes(v.Base),
		root: &directive{name: "main"}, modules: map[string]bool{}}
	for k, x := range v.Variables {
		a.vars[k] = x
	}
	for _, f := range v.Files {
		a.files[slashes(f.Path)] = f.Text
	}
	a.parse(slashes(v.Main), a.files[slashes(v.Main)], a.root, 0)
	a.flatten(a.root)
	for _, f := range s.FolderConfigs {
		if p := slashes(f.Path); path.Base(p) == ".htaccess" {
			d := &directive{name: "directory", args: []string{path.Dir(p)}, parent: a.root, pos: Pos{File: p}}
			a.parse(p, f.Text, d, 99)
			a.flatten(d)
			a.access = append(a.access, d)
		}
	}
	hosts := a.root.all("virtualhost")
	if len(hosts) == 0 {
		return []*Site{a.site(a.root, nil)}, nil
	}
	for i, h := range hosts {
		site := a.site(h, h)
		for j := range site.Binds {
			first := true
			for _, earlier := range sites[:i] {
				first = first && earlier.hasPort(site.Binds[j].Port, site.Binds[j].TLS) < 2
			}
			site.Binds[j].Default = first
		}
		sites = append(sites, site)
	}
	return sites, notes
}

type apacheSite struct {
	*apache
	block *directive
}

// blocks lists the main configuration first and the virtual host after it,
// which is the order in which Apache merges them.
func (a *apacheSite) blocks() []*directive {
	if a.block == a.root {
		return []*directive{a.root}
	}
	return []*directive{a.root, a.block}
}

func (a *apache) site(block, host *directive) *Site {
	e := &apacheSite{a, block}
	s := &Site{Kind: "apache", Pos: block.pos, engine: e}
	if host == nil {
		s.Pos = Pos{File: slashes(a.conf.Main)}
	}
	for _, d := range block.all("servername") {
		name := strings.TrimPrefix(strings.TrimPrefix(d.arg(0), "https://"), "http://")
		name, _, _ = strings.Cut(name, ":")
		s.Names = append(s.Names, name)
	}
	for _, d := range block.all("serveralias") {
		s.Names = append(s.Names, d.args...)
	}
	ssl := false
	if d := block.last("sslengine"); d != nil {
		ssl = strings.EqualFold(d.arg(0), "on")
	}
	addresses := []string{}
	if host != nil {
		addresses = host.args
	} else {
		for _, d := range a.root.all("listen") {
			addresses = append(addresses, d.arg(0))
		}
	}
	for _, where := range addresses {
		b := Bind{Port: 80, TLS: ssl, Default: host == nil}
		if i := strings.LastIndex(where, ":"); i >= 0 && !strings.HasSuffix(where, "]") {
			b.Address = strings.Trim(where[:i], "[]*")
			b.Port, _ = strconv.Atoi(where[i+1:])
		} else if p, err := strconv.Atoi(where); err == nil {
			b.Port = p
		}
		s.Binds = append(s.Binds, b)
	}
	if d := block.last("documentroot"); d != nil {
		s.Maps = append(s.Maps, Map{"/", absolute(d.arg(0), a.base), d.pos})
	}
	for _, b := range e.blocks() {
		for _, d := range b.all("alias") {
			s.Maps = append(s.Maps, Map{strings.TrimSuffix(d.arg(0), "/"), absolute(d.arg(1), a.base), d.pos})
		}
		for _, d := range b.all("proxypass") {
			s.Backends = append(s.Backends, apacheBackend(d, d.arg(1))...)
		}
		for _, d := range b.all("header") {
			if h, ok := apacheHeader(d); ok {
				s.Headers = append(s.Headers, h)
			}
		}
		for _, l := range b.all("location") {
			for _, d := range l.all("proxypass") {
				s.Backends = append(s.Backends, apacheBackend(d, d.arg(0))...)
			}
			if kinds := apacheKinds(l); len(kinds) > 0 && l.arg(0) != "~" && !strings.ContainsAny(l.arg(0), "*?[") {
				s.Rules = append(s.Rules, Rule{URL: l.arg(0), Kinds: kinds, Pos: l.pos})
			}
		}
	}
	for _, d := range e.directories(false) {
		kinds := apacheKinds(d)
		dir := slashes(d.arg(0))
		if len(kinds) == 0 || dir == "/" || d.arg(0) == "~" || strings.ContainsAny(dir, "*?[") {
			continue
		}
		s.Windows = a.snap.OS == "windows"
		for _, u := range s.URLs(dir) {
			s.Rules = append(s.Rules, Rule{URL: u, Kinds: kinds, Pos: d.pos})
		}
	}
	return s
}

// directories returns the Directory sections for this site from the shortest
// to the longest, with the .htaccess files that Apache does read. With
// ignored it returns the .htaccess files that Apache does not read.
func (a *apacheSite) directories(ignored bool) (found []*directive) {
	for _, b := range a.blocks() {
		found = append(found, b.all("directory")...)
	}
	sort.SliceStable(found, func(i, j int) bool { return len(found[i].arg(0)) < len(found[j].arg(0)) })
	var read, unread []*directive
	for _, h := range a.access {
		if o := a.override(found, h.arg(0)); o == nil || len(o.args) == 1 && strings.EqualFold(o.arg(0), "none") {
			unread = append(unread, h)
		} else {
			read = append(read, h)
		}
	}
	if ignored {
		return unread
	}
	return append(found, read...)
}

func (a *apacheSite) override(sections []*directive, dir string) (last *directive) {
	for _, d := range sections {
		if _, ok := within(dir, slashes(d.arg(0)), a.snap.OS == "windows"); ok || d.arg(0) == "/" {
			if o := d.all("allowoverride"); len(o) > 0 {
				last = o[len(o)-1]
			}
		}
	}
	return last
}

func apacheBackend(d *directive, target string) []Backend {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return nil
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443", "ajp": "8009", "ws": "80", "wss": "443"}[u.Scheme]
	}
	p, _ := strconv.Atoi(port)
	if p == 0 {
		return nil
	}
	return []Backend{{u.Hostname(), p, d.pos}}
}

func apacheHeader(d *directive) (Header, bool) {
	args := d.args
	if len(args) > 0 && (strings.EqualFold(args[0], "always") || strings.EqualFold(args[0], "onsuccess")) {
		args = args[1:]
	}
	if len(args) < 3 || !regexp.MustCompile(`(?i)^(set|setifempty|append|merge|add)$`).MatchString(args[0]) || len(args) > 3 {
		return Header{}, false // unset, or only under a condition
	}
	return Header{args[1], args[2], d.pos}, true
}

// apacheKinds says how a section keeps visitors out.
func apacheKinds(d *directive) (kinds []string) {
	var walk func(*directive)
	seen := map[string]bool{}
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			kinds = append(kinds, k)
		}
	}
	walk = func(b *directive) {
		for _, r := range b.block {
			switch r.name {
			case "require":
				words := strings.ToLower(strings.Join(r.args, " "))
				switch {
				case words == "all denied":
					add(Deny)
				case words == "all granted", strings.HasPrefix(words, "not "), strings.HasPrefix(words, "method "):
				case strings.HasPrefix(words, "ip "), strings.HasPrefix(words, "host "), words == "local", strings.HasPrefix(words, "forward-dns "):
					add(Net)
				default:
					add(Login)
				}
			case "deny":
				if strings.EqualFold(r.arg(1), "all") {
					if len(b.all("allow")) > 0 {
						add(Net)
					} else {
						add(Deny)
					}
				}
			case "requireall", "requireany", "requirenone":
				walk(r)
			}
		}
	}
	walk(d)
	return kinds
}

func (a *apacheSite) whyServed(s *Site, target, file string) Cause {
	c := Cause{Pos: s.Pos, Text: "Nothing in this site refuses the file, so Apache serves it"}
	for _, h := range a.directories(true) {
		if _, ok := within(file, h.arg(0), s.Windows); ok && (len(apacheKinds(h)) > 0 || a.hasFileRule(h)) {
			c.Text = "The rules in " + h.pos.File + " do nothing: AllowOverride is None, so Apache does not read the file"
			if o := a.override(a.directories(false), h.arg(0)); o != nil {
				c.Pos = o.pos
			}
			break
		}
	}
	if strings.Contains(target, "/.") {
		c.Fix = "<DirectoryMatch \"/\\.(?!well-known)\">\n    Require all denied\n</DirectoryMatch>\n<FilesMatch \"^\\.\">\n    Require all denied\n</FilesMatch>"
	} else {
		pattern := strings.Replace(fileRegex(file), "/", "^", 1)
		c.Fix = "<FilesMatch \"" + pattern + "\">\n    Require all denied\n</FilesMatch>"
	}
	return c
}

func (a *apacheSite) hasFileRule(d *directive) bool {
	for _, name := range []string{"files", "filesmatch"} {
		for _, f := range d.all(name) {
			if len(apacheKinds(f)) > 0 {
				return true
			}
		}
	}
	return false
}

func (a *apacheSite) whyListed(s *Site, target, dir string) Cause {
	c := Cause{Pos: s.Pos, Text: "The option Indexes is on for this folder", Fix: "Options -Indexes"}
	for _, d := range a.directories(false) {
		if _, ok := within(dir, slashes(d.arg(0)), s.Windows); !ok && d.arg(0) != "/" {
			continue
		}
		for _, o := range d.all("options") {
			for _, w := range o.args {
				if w = strings.ToLower(strings.TrimPrefix(w, "+")); w == "indexes" || w == "all" {
					c.Pos = o.pos
				}
			}
		}
	}
	return c
}

func (a *apacheSite) whyRuleFails(s *Site, r Rule, target string) Cause {
	c := Cause{Pos: r.Pos, Text: "The rule does not cover this form of the address"}
	for _, b := range a.blocks() {
		for _, l := range b.all("location") {
			if l.pos == r.Pos {
				c.Text = "A Location section protects one address, not the folder behind it"
				if _, ok := within(target, r.URL, true); ok && s.Windows && !strings.HasPrefix(target, r.URL) {
					c.Text = "A Location section tells capital letters apart, but Windows does not when it opens the file"
				}
				if dir := s.FileOf(r.URL); dir != "" {
					c.Fix = "# protect the folder itself\n<Directory \"" + dir + "\">\n    # move the rules of the Location section here\n</Directory>"
				}
			}
			if _, ok := within(target, l.arg(0), false); !ok || l.pos == r.Pos {
				continue
			}
			for _, q := range l.all("require") {
				if strings.EqualFold(strings.Join(q.args, " "), "all granted") {
					return Cause{Pos: q.pos, Text: "\"Require all granted\" in this Location section replaces the rule from " + r.Pos.String(),
						Fix: "# at line " + strconv.Itoa(q.pos.Line) + ": remove \"Require all granted\", or add\nAuthMerging And"}
				}
			}
		}
	}
	return c
}

func (a *apacheSite) whyNoHeader(s *Site, h Header, target string) Cause {
	c := Cause{Pos: h.Pos, Text: "It is set here, but does not reach the visitor"}
	if !a.modules["headers"] {
		c.Text = "The module mod_headers is not loaded"
		c.Fix = "LoadModule headers_module modules/mod_headers.so"
	}
	return c
}

func (a *apacheSite) headerFix(s *Site, headers [][2]string) string {
	var lines []string
	for _, h := range headers {
		lines = append(lines, fmt.Sprintf("Header always set %s \"%s\"", h[0], h[1]))
	}
	return strings.Join(lines, "\n")
}

func (a *apacheSite) tlsFix(s *Site) Cause {
	c := Cause{Text: "Nothing sets SSLProtocol, so the default of this Apache version counts", Pos: s.Pos, Fix: "SSLProtocol -all +TLSv1.2 +TLSv1.3"}
	if d := a.block.last("sslprotocol"); d != nil {
		c.Text, c.Pos = "SSLProtocol is "+strings.Join(d.args, " "), d.pos
	}
	return c
}

func (a *apacheSite) extra(s *Site) (found []Extra) {
	for _, b := range a.blocks() {
		for _, l := range b.all("location") {
			for _, h := range l.all("sethandler") {
				sign := map[string]string{"server-status": "Apache Server Status", "server-info": "Apache Server Information"}[strings.ToLower(h.arg(0))]
				if sign == "" {
					continue
				}
				found = append(found, Extra{ID: "status-page", Severity: "medium", Title: "Strangers can see the Apache " + strings.TrimPrefix(strings.ToLower(h.arg(0)), "server-") + " page",
					Detail: "It shows the addresses that visitors open, or the whole configuration",
					Cause:  Cause{Text: "Nothing limits who may see it, or a proxy in front makes every visitor look local", Pos: l.pos, Fix: "<Location \"" + l.arg(0) + "\">\n    Require ip 192.0.2.10    # your own address\n</Location>"},
					URL:    l.arg(0), Sign: sign, Limited: len(apacheKinds(l)) > 0})
			}
		}
	}
	return found
}
