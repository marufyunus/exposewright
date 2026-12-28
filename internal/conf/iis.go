// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package conf

import (
	"encoding/xml"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/marufyunus/exposewright/internal/snap"
)

// node is an XML element that knows its line.
type node struct {
	name  string
	attrs map[string]string
	kids  []*node
	pos   Pos
}

func (n *node) attr(name string) string { return n.attrs[strings.ToLower(name)] }

func (n *node) find(names ...string) (found []*node) {
	if len(names) == 0 {
		return []*node{n}
	}
	for _, k := range n.kids {
		if strings.EqualFold(k.name, names[0]) {
			found = append(found, k.find(names[1:]...)...)
		}
	}
	return found
}

func parseXML(file, text string) (*node, error) {
	top := &node{}
	stack := []*node{top}
	d := xml.NewDecoder(strings.NewReader(text))
	d.Strict = false
	for {
		line, _ := d.InputPos()
		t, err := d.Token()
		if err != nil {
			if len(top.kids) > 0 {
				return top.kids[0], nil
			}
			return nil, err
		}
		switch t := t.(type) {
		case xml.StartElement:
			n := &node{name: t.Name.Local, attrs: map[string]string{}, pos: Pos{file, line}}
			for _, a := range t.Attr {
				n.attrs[strings.ToLower(a.Name.Local)] = a.Value
			}
			last := stack[len(stack)-1]
			last.kids = append(last.kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

// layer is a piece of configuration that counts for a URL and all below it.
type layer struct {
	url string
	at  *node
}

type iis struct {
	snap   *snap.Snapshot
	name   string
	layers []layer // from the outside in
}

// envPath replaces %SystemDrive% and its like, which IIS uses in paths.
func envPath(p string) string {
	return regexp.MustCompile(`%\w+%`).ReplaceAllStringFunc(p, func(m string) string {
		switch strings.ToLower(m) {
		case "%systemdrive%":
			return "C:"
		case "%windir%", "%systemroot%":
			return `C:\Windows`
		}
		return m
	})
}

func loadIIS(s *snap.Snapshot, v *snap.Server) (sites []*Site, notes []string) {
	if len(v.Files) == 0 {
		return nil, nil
	}
	host, err := parseXML(v.Files[0].Path, v.Files[0].Text)
	if err != nil {
		return nil, []string{"The IIS configuration could not be read: " + err.Error()}
	}
	webs := map[string]*node{}
	for _, f := range s.FolderConfigs {
		p := strings.ToLower(slashes(f.Path))
		if path.Base(p) != "web.config" {
			continue
		}
		n, err := parseXML(f.Path, f.Text)
		if err != nil {
			notes = append(notes, f.Path+" is not valid XML, so it was left out")
			continue
		}
		webs[path.Dir(p)] = n
	}
	for _, x := range host.find("system.applicationHost", "sites", "site") {
		e := &iis{snap: s, name: x.attr("name")}
		site := &Site{Kind: "iis", Label: x.attr("name"), Pos: x.pos, engine: e, Windows: true}
		for _, b := range x.find("bindings", "binding") {
			info := b.attr("bindingInformation")
			protocol := strings.ToLower(b.attr("protocol"))
			if protocol != "http" && protocol != "https" {
				continue
			}
			i := strings.LastIndex(info, ":")
			if i < 0 {
				continue
			}
			name, rest := info[i+1:], info[:i]
			j := strings.LastIndex(rest, ":")
			port, _ := strconv.Atoi(rest[j+1:])
			address := strings.Trim(rest[:max(j, 0)], "*[]")
			site.Binds = append(site.Binds, Bind{Address: address, Port: port, TLS: protocol == "https", Default: name == ""})
			if name != "" && site.Matches(name) == 0 {
				site.Names = append(site.Names, name)
			}
		}
		for _, app := range x.find("application") {
			for _, dir := range app.find("virtualDirectory") {
				u := strings.TrimSuffix(app.attr("path"), "/") + dir.attr("path")
				if len(u) > 1 {
					u = strings.TrimSuffix(u, "/")
				}
				site.Maps = append(site.Maps, Map{u, slashes(envPath(dir.attr("physicalPath"))), dir.pos})
			}
		}
		e.layers = append(e.layers, layer{"/", host})
		e.locations(host, x.attr("name"), true)
		e.folders(site, webs)
		e.rules(site)
		for _, h := range e.effective("/", "system.webServer", "httpProtocol", "customHeaders") {
			site.Headers = append(site.Headers, Header{h.attr("name"), h.attr("value"), h.pos})
		}
		sites = append(sites, site)
	}
	return sites, notes
}

// locations adds the location elements of a file. Those in the main file
// carry the site name in front.
func (e *iis) locations(top *node, base string, main bool) {
	for _, l := range top.find("location") {
		p := strings.Trim(slashes(l.attr("path")), "/")
		if main {
			if p == "" {
				e.layers = append(e.layers, layer{"/", l})
			} else if rest, ok := within(p, base, true); ok {
				e.layers = append(e.layers, layer{"/" + rest, l})
			}
		} else {
			e.layers = append(e.layers, layer{strings.TrimSuffix(base, "/") + "/" + p, l})
		}
	}
}

func (e *iis) folders(s *Site, webs map[string]*node) {
	type found struct {
		url string
		top *node
	}
	var all []found
	for dir, top := range webs {
		for _, u := range s.URLs(dir) {
			all = append(all, found{u, top})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if len(all[i].url) != len(all[j].url) {
			return len(all[i].url) < len(all[j].url)
		}
		return all[i].url < all[j].url
	})
	for _, f := range all {
		e.layers = append(e.layers, layer{f.url, f.top})
		e.locations(f.top, f.url, false)
	}
}

// above returns the layers that count for a URL, from the outside in.
func (e *iis) above(url string) (found []layer) {
	for _, l := range e.layers {
		if _, ok := within(url, l.url, true); ok || l.url == "/" {
			found = append(found, l)
		}
	}
	return found
}

// effective merges a collection the way IIS does: add, remove and clear.
func (e *iis) effective(url string, section ...string) (items []*node) {
	key := func(n *node) string {
		for _, a := range []string{"name", "fileExtension", "segment", "sequence", "verb"} {
			if v := n.attr(a); v != "" {
				return strings.ToLower(v)
			}
		}
		return ""
	}
	for _, l := range e.above(url) {
		for _, s := range l.at.find(section...) {
			for _, k := range s.kids {
				switch strings.ToLower(k.name) {
				case "clear":
					items = nil
				case "remove":
					keep := items[:0:0]
					for _, i := range items {
						if key(i) != key(k) {
							keep = append(keep, i)
						}
					}
					items = keep
				default:
					items = append(items, k)
				}
			}
		}
	}
	return items
}

// value returns the innermost setting of an attribute, and where it is.
func (e *iis) value(url, attr string, section ...string) (string, Pos) {
	value, pos := "", Pos{}
	for _, l := range e.above(url) {
		for _, s := range l.at.find(section...) {
			if v := s.attr(attr); v != "" {
				value, pos = v, s.pos
			}
		}
	}
	return value, pos
}

func (e *iis) rules(s *Site) {
	for _, l := range e.layers {
		var kinds []string
		var pos Pos
		for _, section := range [][]string{{"system.web", "authorization"}, {"system.webServer", "security", "authorization"}} {
			for _, a := range l.at.find(section...) {
				for _, k := range a.kids {
					deny := strings.EqualFold(k.name, "deny") || strings.EqualFold(k.attr("accessType"), "Deny")
					if users := k.attr("users"); deny && k.attr("verbs") == "" && (users == "?" || users == "*") {
						if len(kinds) == 0 {
							kinds, pos = []string{Login}, a.pos
						}
					}
				}
			}
		}
		for _, i := range l.at.find("system.webServer", "security", "ipSecurity") {
			if strings.EqualFold(i.attr("allowUnlisted"), "false") {
				kinds, pos = append(kinds, Net), i.pos
			}
		}
		if len(kinds) > 0 {
			s.Rules = append(s.Rules, Rule{URL: l.url, Kinds: kinds, Pos: pos})
		}
	}
	for _, h := range e.effective("/", "system.webServer", "security", "requestFiltering", "hiddenSegments") {
		if name := h.attr("segment"); name != "" && !strings.EqualFold(name, "web.config") {
			s.Rules = append(s.Rules, Rule{URL: "/" + name, Kinds: []string{Deny}, Pos: h.pos})
		}
	}
}

// once reminds of the rule that breaks most hand-made changes to web.config.
const once = "<!-- in web.config. Add only what is missing: IIS stops with error 500 if an element is there twice -->\n"

func (e *iis) whyServed(s *Site, target, file string) Cause {
	c := Cause{Pos: s.Pos, Text: "Nothing in the request filtering of this site refuses the file"}
	ext := strings.ToLower(path.Ext(file))
	name := path.Base(file)
	if !strings.Contains(name, ".") {
		ext = "."
	}
	exact := false
	for _, m := range e.effective(target, "system.webServer", "staticContent") {
		switch have := strings.ToLower(m.attr("fileExtension")); {
		case have == ext && have == ".":
			exact = true
			c.Pos, c.Text = m.pos, "A mimeMap for \".\" makes IIS serve files without an extension. Without it, IIS refuses them"
		case have == ext:
			exact = true
			c.Pos, c.Text = m.pos, "IIS allows downloads of the type "+ext+" here"
		case (have == ".*" || have == "*") && !exact:
			c.Pos, c.Text = m.pos, "A mimeMap for \""+have+"\" makes IIS serve files of any type. Without it, IIS refuses unknown types"
		}
	}
	base := path.Base(file)
	if ext != "." && ext != base && !strings.Contains("|.zip|.txt|.json|.xml|.html|.7z|.gz|", "|"+ext+"|") {
		c.Fix = once + "<system.webServer>\n  <security>\n    <requestFiltering>\n      <fileExtensions>\n        <add fileExtension=\"" + ext + "\" allowed=\"false\" />\n      </fileExtensions>\n    </requestFiltering>\n  </security>\n</system.webServer>"
	} else {
		if strings.Contains(target, "/.") {
			for _, part := range strings.Split(target, "/") {
				if strings.HasPrefix(part, ".") {
					base = part
					break
				}
			}
		}
		c.Fix = once + "<system.webServer>\n  <security>\n    <requestFiltering>\n      <hiddenSegments>\n        <add segment=\"" + base + "\" />\n      </hiddenSegments>\n    </requestFiltering>\n  </security>\n</system.webServer>"
	}
	return c
}

func (e *iis) whyListed(s *Site, target, dir string) Cause {
	_, pos := e.value(target, "enabled", "system.webServer", "directoryBrowse")
	return Cause{Text: "Directory browsing is on", Pos: pos, Fix: once + "<system.webServer>\n  <directoryBrowse enabled=\"false\" />\n</system.webServer>"}
}

func (e *iis) whyRuleFails(s *Site, r Rule, target string) Cause {
	c := Cause{Pos: r.Pos, Text: "The rule does not cover this form of the address"}
	if r.Has(Login) {
		for _, l := range e.above(r.URL) {
			for _, a := range l.at.find("system.web", "authorization") {
				if a.pos == r.Pos {
					c.Text = "Rules under system.web only cover ASP.NET pages. IIS hands out all other files without asking"
					c.Fix = once + "<system.webServer>\n  <security>\n    <authorization>\n      <remove users=\"*\" roles=\"\" verbs=\"\" />\n      <add accessType=\"Deny\" users=\"?\" />\n      <add accessType=\"Allow\" users=\"*\" />\n    </authorization>\n  </security>\n</system.webServer>\n" +
						"(needs the Windows feature \"URL Authorization\", Web-Url-Auth)"
				}
			}
		}
		if on, pos := e.value(target, "enabled", "system.webServer", "security", "authentication", "anonymousAuthentication"); c.Fix == "" && !strings.EqualFold(on, "false") {
			c.Text = "Anonymous visitors are still allowed here, and the rule does not stop them"
			if pos.File != "" {
				c.Pos = pos
			}
		}
	}
	return c
}

func (e *iis) whyNoHeader(s *Site, h Header, target string) Cause {
	return Cause{Pos: h.Pos, Text: "It is set here, but does not reach the visitor. The program behind this address or a proxy may remove it"}
}

func (e *iis) headerFix(s *Site, headers [][2]string) string {
	fix := once + "<system.webServer>\n  <httpProtocol>\n    <customHeaders>\n"
	for _, h := range headers {
		fix += "      <add name=\"" + h[0] + "\" value=\"" + h[1] + "\" />\n"
	}
	return fix + "    </customHeaders>\n  </httpProtocol>\n</system.webServer>"
}

func (e *iis) tlsFix(s *Site) Cause {
	key := `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols`
	return Cause{Text: "Windows decides this in the registry, not IIS. Nothing there turns the old versions off", Pos: Pos{File: key},
		Fix: "# PowerShell as administrator, then restart Windows\nforeach ($v in 'TLS 1.0','TLS 1.1') {\n    $k = \"HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\$v\\Server\"\n    New-Item $k -Force | Out-Null\n    Set-ItemProperty $k Enabled 0 -Type DWord\n}"}
}

func (e *iis) extra(s *Site) (found []Extra) {
	// Where a section can sit: the site itself and each application below it.
	urls := map[string]bool{"/": true}
	for _, l := range e.layers {
		urls[l.url] = true
	}
	var order []string
	for u := range urls {
		order = append(order, u)
	}
	sort.Strings(order)
	seen := map[Pos]bool{}
	add := func(x Extra) {
		if !seen[x.Cause.Pos] {
			seen[x.Cause.Pos] = true
			found = append(found, x)
		}
	}
	for _, u := range order {
		slash := strings.TrimSuffix(u, "/")
		if v, pos := e.value(u, "validationKey", "system.web", "machineKey"); v != "" && !strings.HasPrefix(strings.ToLower(v), "autogenerate") {
			add(Extra{ID: "fixed-machine-key", Severity: "medium", Title: "A fixed machine key sits in the configuration",
				Detail: "Anyone who gets hold of it can forge page state and logins, and with that run code on the server",
				Cause:  Cause{Text: "machineKey has a written-out validationKey", Pos: pos, Fix: "Remove the machineKey element so that Windows makes the keys.\nOn a web farm, make new keys and encrypt the section with aspnet_regiis -pe"}})
		}
		if v, pos := e.value(u, "enabled", "system.web", "trace"); strings.EqualFold(v, "true") {
			if local, _ := e.value(u, "localOnly", "system.web", "trace"); strings.EqualFold(local, "false") {
				add(Extra{ID: "trace", Severity: "high", Title: "Strangers can see the ASP.NET trace of other visitors",
					Detail: "It holds session ids, form contents and server settings",
					Cause:  Cause{Text: "trace is on, and localOnly is false", Pos: pos, Fix: "<trace enabled=\"false\" />"}, URL: slash + "/trace.axd", Sign: "Application Trace"})
			}
		}
		if v, pos := e.value(u, "mode", "system.web", "customErrors"); strings.EqualFold(v, "off") {
			add(Extra{ID: "detailed-errors", Severity: "medium", Title: "ASP.NET shows its error details to strangers",
				Detail: "Error pages give away source code lines, paths and versions",
				Cause:  Cause{Text: "customErrors is Off", Pos: pos, Fix: "<customErrors mode=\"RemoteOnly\" />"}, URL: slash + "/exposewright-missing.aspx", Sign: "Version Information"})
		}
		if v, pos := e.value(u, "errorMode", "system.webServer", "httpErrors"); strings.EqualFold(v, "detailed") {
			add(Extra{ID: "detailed-errors", Severity: "medium", Title: "IIS shows its error details to strangers",
				Detail: "Error pages give away the folders on the server and its modules",
				Cause:  Cause{Text: "httpErrors has errorMode Detailed", Pos: pos, Fix: "<httpErrors errorMode=\"DetailedLocalOnly\" />"}, URL: slash + "/exposewright-missing", Sign: "Physical Path"})
		}
		if v, pos := e.value(u, "debug", "system.web", "compilation"); strings.EqualFold(v, "true") {
			add(Extra{ID: "debug", Severity: "low", Title: "An ASP.NET application runs in debug mode",
				Detail: "Requests never time out and more details end up in errors",
				Cause:  Cause{Text: "compilation has debug on", Pos: pos, Fix: "<compilation debug=\"false\" />"}})
		}
	}
	return found
}
