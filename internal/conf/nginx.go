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

// directive is one line or block of an nginx configuration.
type directive struct {
	name   string
	args   []string
	block  []*directive
	parent *directive
	pos    Pos
}

func (d *directive) arg(i int) string {
	if i < len(d.args) {
		return d.args[i]
	}
	return ""
}

func (d *directive) all(name string) (found []*directive) {
	for _, c := range d.block {
		if c.name == name {
			found = append(found, c)
		}
	}
	return found
}

// last finds a directive here or in the nearest block around, which is how
// nginx inherits.
func (d *directive) last(name string) *directive {
	for b := d; b != nil; b = b.parent {
		if all := b.all(name); len(all) > 0 {
			return all[len(all)-1]
		}
	}
	return nil
}

// group returns all directives of a name from the nearest block that has any.
func (d *directive) group(name string) []*directive {
	for b := d; b != nil; b = b.parent {
		if all := b.all(name); len(all) > 0 {
			return all
		}
	}
	return nil
}

type token struct {
	text   string
	line   int
	quoted bool
}

func nginxTokens(text string) (out []token) {
	line := 1
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case c == ';' || c == '{' || c == '}':
			out = append(out, token{string(c), line, false})
			i++
		case c == '"' || c == '\'':
			start := line
			var b strings.Builder
			for i++; i < len(text) && text[i] != c; i++ {
				if text[i] == '\\' && i+1 < len(text) && (text[i+1] == c || text[i+1] == '\\') {
					i++
				}
				if text[i] == '\n' {
					line++
				}
				b.WriteByte(text[i])
			}
			i++
			out = append(out, token{b.String(), start, true})
		default:
			start := i
			for i < len(text) && !strings.ContainsRune(" \t\r\n;", rune(text[i])) {
				if text[i] == '{' && (i == start || text[i-1] != '$') && !strings.ContainsAny(text[start:i], `\^(`) {
					break
				}
				if text[i] == '}' && !strings.Contains(text[start:i], "{") {
					break
				}
				if text[i] == '\\' {
					i++
				}
				i++
			}
			i = min(i, len(text))
			if i == start {
				i++
			}
			out = append(out, token{text[start:i], line, false})
		}
	}
	return out
}

type nginx struct {
	snap  *snap.Snapshot
	conf  *snap.Server
	files map[string]string
	root  *directive
}

func (n *nginx) parse(file string, into *directive, depth int) {
	text, ok := n.files[slashes(file)]
	if !ok || depth > 20 {
		return
	}
	block := into
	var words []token
	for _, t := range nginxTokens(text) {
		switch {
		case !t.quoted && t.text == "}":
			if block != into && block.parent != nil {
				block = block.parent
			}
			words = nil
		case !t.quoted && (t.text == ";" || t.text == "{"):
			if len(words) == 0 {
				continue
			}
			d := &directive{name: words[0].text, parent: block, pos: Pos{file, words[0].line}}
			for _, w := range words[1:] {
				d.args = append(d.args, w.text)
			}
			words = nil
			if t.text == ";" && d.name == "include" {
				n.include(d.arg(0), block, depth)
				continue
			}
			block.block = append(block.block, d)
			if t.text == "{" {
				block = d
			}
		default:
			words = append(words, t)
		}
	}
}

func (n *nginx) include(pattern string, into *directive, depth int) {
	pattern = absolute(pattern, path.Dir(slashes(n.conf.Main)))
	var names []string
	for f := range n.files {
		if ok, _ := path.Match(pattern, f); ok || f == pattern {
			names = append(names, f)
		}
	}
	sort.Strings(names)
	for _, f := range names {
		n.parse(f, into, depth+1)
	}
}

func loadNginx(s *snap.Snapshot, v *snap.Server) (sites []*Site, notes []string) {
	n := &nginx{snap: s, conf: v, files: map[string]string{}, root: &directive{name: "main"}}
	for _, f := range v.Files {
		n.files[slashes(f.Path)] = f.Text
	}
	n.parse(slashes(v.Main), n.root, 0)
	for _, http := range n.root.all("http") {
		for _, server := range http.all("server") {
			sites = append(sites, n.site(server))
		}
	}
	if len(sites) == 0 {
		notes = append(notes, "nginx has no sites in "+v.Main)
	}
	return sites, notes
}

type nginxSite struct {
	*nginx
	server *directive
}

func (n *nginx) site(server *directive) *Site {
	s := &Site{Kind: "nginx", Pos: server.pos, engine: &nginxSite{n, server}}
	for _, d := range server.all("server_name") {
		for _, name := range d.args {
			if name != "" && name != "_" {
				s.Names = append(s.Names, name)
			}
		}
	}
	for _, d := range server.all("listen") {
		b := Bind{Port: 80}
		where := d.arg(0)
		if strings.HasPrefix(where, "unix:") {
			continue
		}
		if i := strings.LastIndex(where, ":"); i >= 0 && !strings.HasSuffix(where, "]") {
			b.Address = strings.Trim(where[:i], "[]")
			b.Port, _ = strconv.Atoi(where[i+1:])
		} else if p, err := strconv.Atoi(where); err == nil {
			b.Port = p
		} else {
			b.Address = strings.Trim(where, "[]")
		}
		for _, a := range d.args[1:] {
			b.TLS = b.TLS || a == "ssl" || a == "quic"
			b.Default = b.Default || a == "default_server"
		}
		s.Binds = append(s.Binds, b)
	}
	if len(s.Binds) == 0 {
		s.Binds = []Bind{{Port: 80}}
	}
	if r := server.last("root"); r != nil {
		s.Maps = append(s.Maps, Map{"/", absolute(r.arg(0), n.conf.Base), r.pos})
	} else {
		s.Maps = append(s.Maps, Map{"/", absolute("html", n.conf.Base), server.pos})
	}
	for _, h := range server.group("add_header") {
		s.Headers = append(s.Headers, Header{h.arg(0), h.arg(1), h.pos})
	}
	n.locations(s, server)
	return s
}

// locationParts splits "location ~* pattern" into its modifier and pattern.
func locationParts(l *directive) (modifier, pattern string) {
	if len(l.args) > 1 {
		return l.args[0], l.args[1]
	}
	for _, m := range []string{"~*", "^~", "~", "="} {
		if strings.HasPrefix(l.arg(0), m) {
			return m, l.arg(0)[len(m):]
		}
	}
	return "", l.arg(0)
}

func (n *nginx) locations(s *Site, block *directive) {
	for _, l := range block.all("location") {
		modifier, pattern := locationParts(l)
		if strings.HasPrefix(pattern, "@") {
			continue
		}
		isRegex := strings.HasPrefix(modifier, "~")
		prefix := pattern
		if isRegex {
			prefix = regexPrefix(pattern)
		}
		if a := l.all("alias"); len(a) > 0 && !isRegex {
			dir := absolute(a[0].arg(0), n.conf.Base)
			s.Maps = append(s.Maps, Map{prefix, dir, a[0].pos})
			if modifier != "=" && !strings.HasSuffix(pattern, "/") && strings.HasSuffix(a[0].arg(0), "/") {
				s.Traps = append(s.Traps, Trap{pattern, dir, l.pos})
			}
		} else if r := l.all("root"); len(r) > 0 {
			dir := absolute(r[0].arg(0), n.conf.Base)
			if isRegex {
				prefix = "/"
			}
			s.Maps = append(s.Maps, Map{prefix, strings.TrimSuffix(dir+strings.TrimSuffix(prefix, "/"), "/"), r[0].pos})
		}
		if kinds := nginxKinds(l); len(kinds) > 0 && prefix != "" {
			s.Rules = append(s.Rules, Rule{URL: prefix, Kinds: kinds, Pos: l.pos, Exact: modifier == "="})
		}
		for _, name := range []string{"proxy_pass", "fastcgi_pass", "uwsgi_pass", "grpc_pass", "scgi_pass"} {
			for _, d := range l.all(name) {
				s.Backends = append(s.Backends, n.backends(d)...)
			}
		}
		n.locations(s, l)
	}
}

// regexPrefix turns simple patterns such as ^/admin/ or /\.git into the URL
// that they start with. It gives up on anything else.
func regexPrefix(p string) string {
	if !strings.HasPrefix(p, "^/") {
		return ""
	}
	p = p[1:]
	end := strings.IndexAny(p, `([{*+?|$.\`)
	if end < 0 {
		return strings.TrimSuffix(p, "$")
	}
	if p[end] == '$' {
		return p[:end]
	}
	if end+1 < len(p) && (p[end] == '*' || p[end] == '?') {
		end--
	}
	if cut := p[:end]; strings.Count(cut, "/") > 0 && len(cut) > 1 && (strings.HasSuffix(cut, "/") || p[end] == '(') {
		return cut
	}
	return ""
}

// nginxKinds says how a location keeps visitors out.
func nginxKinds(l *directive) (kinds []string) {
	own := func(name string) *directive {
		if all := l.all(name); len(all) > 0 {
			return all[0]
		}
		return nil
	}
	if d := own("auth_basic"); d != nil && d.arg(0) != "off" || own("auth_request") != nil || own("auth_jwt") != nil {
		kinds = append(kinds, Login)
	}
	denies, allows := false, false
	for _, d := range l.all("deny") {
		denies = denies || d.arg(0) == "all"
	}
	allows = own("allow") != nil
	if denies && allows {
		kinds = append(kinds, Net)
	} else if denies || own("internal") != nil {
		kinds = append(kinds, Deny)
	}
	if d := own("return"); d != nil && (d.arg(0) == "403" || d.arg(0) == "404" || d.arg(0) == "444") {
		kinds = append(kinds, Deny)
	}
	return kinds
}

func (n *nginx) backends(d *directive) (found []Backend) {
	target := d.arg(0)
	if strings.Contains(target, "unix:") || strings.Contains(target, "$") {
		return nil
	}
	if !strings.Contains(target, "://") {
		target = "x://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	add := func(host, port string, pos Pos) {
		if p, err := strconv.Atoi(port); err == nil {
			found = append(found, Backend{host, p, pos})
		}
	}
	for _, http := range n.root.all("http") {
		for _, up := range http.all("upstream") {
			if up.arg(0) != u.Host {
				continue
			}
			for _, server := range up.all("server") {
				if host, port, ok := strings.Cut(server.arg(0), ":"); ok && host != "unix" {
					add(host, port, server.pos)
				}
			}
			return found
		}
	}
	port := u.Port()
	if port == "" && d.name == "proxy_pass" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	add(u.Hostname(), port, d.pos)
	return found
}

var lookahead = regexp.MustCompile(`\(\?!(?:[^()]|\([^()]*\))*\)`)

// locate finds the location that nginx uses for a URL.
func (n *nginxSite) locate(target string) *directive { return locateIn(n.server, target) }

func locateIn(block *directive, target string) *directive {
	var best *directive
	bestLen, final := -1, false
	for _, l := range block.all("location") {
		modifier, pattern := locationParts(l)
		if modifier == "=" && pattern == target {
			return l
		}
		if (modifier == "" || modifier == "^~") && strings.HasPrefix(target, pattern) && len(pattern) > bestLen {
			best, bestLen, final = l, len(pattern), modifier == "^~"
		}
	}
	if best != nil {
		if inner := locateIn(best, target); inner != nil {
			best = inner
			if m, _ := locationParts(inner); strings.HasPrefix(m, "~") {
				return inner
			}
		}
	}
	if !final {
		for _, l := range block.all("location") {
			modifier, pattern := locationParts(l)
			if !strings.HasPrefix(modifier, "~") {
				continue
			}
			if modifier == "~*" {
				pattern = "(?i)" + pattern
			}
			// Go has no lookahead. Without it the pattern matches a little more.
			if re, err := regexp.Compile(lookahead.ReplaceAllString(pattern, "")); err == nil && re.MatchString(target) {
				if inner := locateIn(l, target); inner != nil {
					return inner
				}
				return l
			}
		}
	}
	return best
}

func locationName(l *directive) string {
	return "location " + strings.Join(l.args, " ")
}

func (n *nginxSite) whyServed(s *Site, target, file string) Cause {
	c := Cause{Pos: n.server.pos}
	where := "No location handles this address, so the site just serves the file"
	if l := n.locate(target); l != nil {
		where, c.Pos = "It is handled by \""+locationName(l)+"\", and nothing there refuses it", l.pos
	}
	c.Text = where
	if ht := n.ignoredHtaccess(s, file); ht != "" {
		c.Text = "The rules in " + ht + " do nothing here: nginx does not read .htaccess files. " + where
	}
	pattern, place := "~* "+fileRegex(file), "# in the server block that starts at line "+strconv.Itoa(n.server.pos.Line)
	if strings.Contains(target, "/.") {
		pattern = `~ /\.(?!well-known)`
	}
	if l := n.locate(target); l != nil {
		switch modifier, _ := locationParts(l); {
		case strings.HasPrefix(modifier, "~"):
			place = "# above line " + strconv.Itoa(l.pos.Line) + ", because the first pattern that fits wins"
		case modifier == "^~":
			place = "# inside \"" + locationName(l) + "\" at line " + strconv.Itoa(l.pos.Line)
		}
	}
	c.Fix = place + "\nlocation " + pattern + " {\n    deny all;\n}"
	return c
}

// fileRegex matches a file and the leftovers like it.
func fileRegex(file string) string {
	base := path.Base(file)
	if strings.HasSuffix(base, "~") {
		return `~$`
	}
	ext := strings.TrimPrefix(path.Ext(base), ".")
	switch {
	case ext == "":
		return "/" + regexp.QuoteMeta(base) + "$"
	case ext == "gz" || ext == "bz2" || ext == "xz" || ext == "zip" || ext == "tar" || ext == "tgz" || ext == "7z" || ext == "rar",
		ext == "php" || strings.HasSuffix(ext, "ml") || ext == "json" || ext == "lock":
		return "/" + regexp.QuoteMeta(base) + "$"
	case strings.Contains("|"+leftovers+"|", "|"+strings.ToLower(ext)+"|"):
		return `\.(` + leftovers + `)$`
	}
	return `\.(` + leftovers + "|" + regexp.QuoteMeta(ext) + `)$`
}

func (n *nginxSite) ignoredHtaccess(s *Site, file string) string {
	for _, f := range n.snap.FolderConfigs {
		p := slashes(f.Path)
		if path.Base(p) != ".htaccess" || !regexp.MustCompile(`(?i)\b(deny|require|auth\w+)\b`).MatchString(f.Text) {
			continue
		}
		if _, ok := within(file, path.Dir(p), s.Windows); ok {
			return f.Path
		}
	}
	return ""
}

func (n *nginxSite) whyListed(s *Site, target, dir string) Cause {
	block := n.server
	if l := n.locate(target); l != nil {
		block = l
	}
	c := Cause{Text: "autoindex is on for this address", Pos: block.pos, Fix: "autoindex off;"}
	if d := block.last("autoindex"); d != nil {
		c.Pos = d.pos
	}
	return c
}

func (n *nginxSite) whyRuleFails(s *Site, r Rule, target string) Cause {
	c := Cause{Pos: r.Pos, Text: "The rule does not cover this form of the address"}
	l := n.locate(target)
	if l == nil {
		return c
	}
	if _, inside := within(target, strings.TrimSuffix(r.URL, "/"), false); inside && l.pos == r.Pos {
		return Cause{Pos: r.Pos, Text: "The rule is in the file, but has no effect. nginx may still run with an older configuration", Fix: "nginx -t && nginx -s reload"}
	}
	if l.pos != r.Pos {
		c.Text = "nginx uses \"" + locationName(l) + "\" for this address (" + l.pos.String() + "), which has no such rule"
		if m, _ := locationParts(l); strings.HasPrefix(m, "~") {
			c.Text += ". Pattern locations win over plain ones"
			c.Fix = "# at line " + strconv.Itoa(r.Pos.Line) + ", so that patterns no longer win\nlocation ^~ " + r.URL + " {"
		}
		if r.Exact {
			c.Text += ". A location with \"=\" covers one single address"
			c.Fix = "# at line " + strconv.Itoa(r.Pos.Line) + "\nlocation ^~ " + r.URL + " {"
		}
	}
	return c
}

func (n *nginxSite) whyNoHeader(s *Site, h Header, target string) Cause {
	c := Cause{Pos: h.Pos, Text: "It is set here, but does not reach the visitor. Something in between may remove it"}
	l := n.locate(target)
	if l == nil {
		return c
	}
	for b := l; b != nil && b != n.server; b = b.parent {
		if own := b.all("add_header"); len(own) > 0 {
			c.Pos = own[0].pos
			c.Text = "\"" + locationName(b) + "\" has an add_header of its own, so nginx drops all the ones from " + h.Pos.String()
			c.Fix = "# repeat it in \"" + locationName(b) + "\"\nadd_header " + h.Name + " \"" + h.Value + "\" always;"
			return c
		}
	}
	return c
}

func (n *nginxSite) headerFix(s *Site, headers [][2]string) string {
	var lines []string
	for _, h := range headers {
		lines = append(lines, fmt.Sprintf("add_header %s \"%s\" always;", h[0], h[1]))
	}
	return strings.Join(lines, "\n")
}

func (n *nginxSite) tlsFix(s *Site) Cause {
	c := Cause{Text: "Nothing sets ssl_protocols, so the default of this nginx version counts", Pos: n.server.pos,
		Fix: "ssl_protocols TLSv1.2 TLSv1.3;"}
	if d := n.server.last("ssl_protocols"); d != nil {
		c.Text, c.Pos = "ssl_protocols is "+strings.Join(d.args, " "), d.pos
	}
	return c
}

func (n *nginxSite) extra(s *Site) (found []Extra) {
	var walk func(*directive)
	walk = func(b *directive) {
		for _, l := range b.all("location") {
			if d := l.all("stub_status"); len(d) > 0 {
				_, pattern := locationParts(l)
				found = append(found, Extra{ID: "status-page", Severity: "low", Title: "Strangers can see the nginx status page",
					Cause: Cause{Text: "stub_status is on without a limit on who may see it", Pos: d[0].pos, Fix: "allow 127.0.0.1;\ndeny all;"},
					URL:   pattern, Sign: "Active connections", Limited: len(nginxKinds(l)) > 0})
			}
			walk(l)
		}
	}
	walk(n.server)
	return found
}
