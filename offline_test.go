// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marufyunus/exposewright/internal/check"
	"github.com/marufyunus/exposewright/internal/cli"
	"github.com/marufyunus/exposewright/internal/conf"
	"github.com/marufyunus/exposewright/internal/probe"
	"github.com/marufyunus/exposewright/internal/snap"
)

func portOf(t *testing.T, address string) int {
	_, p, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

func listen(t *testing.T, address string, h http.Handler, config *tls.Config) int {
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Skip("cannot listen on " + address)
	}
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.Listener.Close()
	s.Listener = l
	if config != nil {
		s.TLS = config
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return portOf(t, l.Addr().String())
}

func snapshot(config string, files map[string]string) *snap.Snapshot {
	f := snap.Folder{Path: "/www"}
	for name, text := range files {
		e := snap.Entry{Path: name, Size: int64(len(text)), Mark: probe.Mark([]byte(text))}
		dir := strings.TrimSuffix(filepath.ToSlash(filepath.Dir(name)), ".")
		f.Dirs = append(f.Dirs, snap.Dir{Path: dir, Index: true, Names: []string{filepath.Base(name)}, Sample: &e})
	}
	return &snap.Snapshot{Format: 1, Host: "web1", Admin: true, Folders: []snap.Folder{f}, Servers: []snap.Server{{
		Kind: "nginx", Main: "/etc/nginx/nginx.conf", Running: true,
		Files: []snap.File{{Path: "/etc/nginx/nginx.conf", Text: config}}}}}
}

func ids(r *check.Report) string {
	var list []string
	for _, f := range r.Findings {
		list = append(list, f.ID)
	}
	return strings.Join(list, " ")
}

// TestTwoDoors has a login that counts for https but not for http, old TLS
// versions, and a server that answers next to its proxy.
func TestTwoDoors(t *testing.T) {
	files := map[string]string{"a.css": "a { }", "team/list.txt": "the team"}
	site := func(login bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			text, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
			switch {
			case login && strings.HasPrefix(r.URL.Path, "/team"):
				w.WriteHeader(401)
			case ok:
				fmt.Fprint(w, text)
			case r.URL.Path == "/":
				fmt.Fprint(w, "<html>home</html>")
			default:
				w.WriteHeader(404)
			}
		})
	}
	secure := listen(t, "127.0.0.1:0", site(true), &tls.Config{MinVersion: tls.VersionTLS10})
	plain := listen(t, "127.0.0.1:0", site(false), nil)
	listen(t, "127.0.0.2:"+strconv.Itoa(secure), site(true), &tls.Config{MinVersion: tls.VersionTLS12})
	s := snapshot(fmt.Sprintf(`http {
server { listen %d ssl; listen %d; server_name a.test; root /www; location /team/ { auth_basic "x"; } }
}`, secure, plain), files)
	r, err := check.Run(check.Options{URL: fmt.Sprintf("https://a.test:%d", secure), Address: "127.0.0.1", Origin: "127.0.0.2", Rate: 500, Timeout: 5 * time.Second}, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"open-rule", "old-tls", "http-stays", "origin-open", "certificate"} {
		if !strings.Contains(ids(r), id) {
			t.Errorf("%s is missing from: %s", id, ids(r))
		}
	}
	for _, f := range r.Findings {
		if f.ID == "open-rule" && !strings.Contains(f.Title, "over http") {
			t.Error(f.Title)
		}
	}
}

// TestSmoothPages makes sure that a site which answers 200 to everything does
// not look full of holes.
func TestSmoothPages(t *testing.T) {
	n := 0
	port := listen(t, "127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html>one page for everything, with all of its usual words and links and more %d</html>", n)
	}), nil)
	s := snapshot(fmt.Sprintf(`http { server { listen %d; server_name a.test; root /www; location /admin { deny all; } location /team { auth_basic x; } } }`, port), nil)
	s.Folders[0].Risky = []snap.Entry{{Path: ".env", Size: 9, Mark: "00000000"}, {Path: "db.sql", Size: 9, Mark: "00000001"}}
	r, err := check.Run(check.Options{URL: fmt.Sprintf("http://a.test:%d", port), Address: "127.0.0.1", Rate: 500, Timeout: 5 * time.Second}, s)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(r); got != "no-https missing-headers" {
		t.Error(got)
	}
}

func TestCommandLine(t *testing.T) {
	port := listen(t, "127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html></html>")
	}), nil)
	url := fmt.Sprintf("http://127.0.0.1:%d", port)
	run := func(code int, args ...string) string {
		t.Helper()
		var out, problems bytes.Buffer
		if got := cli.Main(args, "test", &out, &problems); got != code {
			t.Errorf("%v returned %d instead of %d: %s", args, got, code, problems.String())
		}
		return out.String() + problems.String()
	}
	old := filepath.Join(t.TempDir(), "old.json")
	result := run(1, "check", url, "--json", "--rate", "500")
	var r check.Report
	if err := json.Unmarshal([]byte(result), &r); err != nil || len(r.Findings) != 2 {
		t.Fatalf("%v\n%s", err, result)
	}
	os.WriteFile(old, []byte(result), 0o644)
	run(0, "check", "--baseline", old, url, "--fail-on-new")
	run(0, "check", url, "--fail-on", "high")
	run(0, "check", url, "--ignore", "no-https", "--ignore", "missing-headers")
	r.Findings = r.Findings[:1]
	less, _ := json.Marshal(r)
	os.WriteFile(old, less, 0o644)
	if text := run(1, "check", url, "--baseline", old, "--fail-on-new"); strings.Count(text, "  new") != 1 {
		t.Error(text)
	}
	run(2)
	run(2, "chek")
	run(2, "check")
	run(2, "check", url, "--local", "--via", "x")
	run(2, "check", url, "--fail-on", "x")
	run(2, "check", url, "--rate", "0")
	run(2, "check", url, "--snapshot", "missing.json")
	run(2, "check", "ftp://a.test")
	run(2, "check", url, "--via", "-oProxyCommand=x")
	run(2, "script", "perl")
	if text := run(1, url, "--short"); strings.Contains(text, "Proof") || !strings.Contains(text, "without encryption") {
		t.Error(text)
	}
	run(1, strings.TrimPrefix(url, "http://"), "--short") // finds out by itself that there is no https
	run(2, url, "missing.json")
	run(2, url, "a", "b")
	t.Chdir(t.TempDir())
	guide := func(code int, answers string, words ...string) {
		t.Helper()
		var out bytes.Buffer
		if got := cli.Guide(strings.NewReader(answers), "test", &out, &out); got != code {
			t.Errorf("the guide returned %d instead of %d: %s", got, code, out.String())
		}
		for _, w := range words {
			if !strings.Contains(out.String(), w) {
				t.Errorf("the guide does not say %q: %s", w, out.String())
			}
		}
	}
	last := map[bool]string{true: "6", false: "5"}[runtime.GOOS == "windows"]
	script := map[bool]string{true: "4", false: "3"}[runtime.GOOS == "windows"]
	guide(1, url+"\nx\n"+last+"\n", "without encryption", "Next time", "exposewright "+url)
	guide(0, "\n"+url+"\n"+script+"\n", "Saved collect.ps1", "as administrator")
	guide(2, "")
	guide(2, url+"\n")
	if raw, err := os.ReadFile("collect.ps1"); err != nil || !bytes.Contains(raw, []byte("param(")) {
		t.Error("the script was not saved")
	}
	os.WriteFile("exposewright-WEB1.json", []byte("{}"), 0o644)
	guide(2, url+"\n1\n", "Use exposewright-WEB1.json")
	run(0, "version")
}

// TestBrokenFiles feeds cut-off configuration to all readers.
func TestBrokenFiles(t *testing.T) {
	texts := map[string]string{
		"nginx":  `http { map $a $b { default "x"; } server { listen [::]:443 ssl; server_name ~^(.+)$ "a b"; location ~* "\.(a|b){2}$" { alias /x/; add_header A 'it''s'; } include *.x; location = / { proxy_pass http://u/; } } upstream u { server 1.2.3.4:5; } }`,
		"apache": "Define A b\n<VirtualHost *:80 [::]:81>\nServerName ${A}\nDocumentRoot \"/x y\"\nAlias /a \"/b\"\n<IfModule !mod_x.c>\n<Directory />\nRequire all denied\nAllowOverride None\n</Directory>\n</IfModule>\nProxyPass /a http://b:1/ \\\n retry=0\nHeader set A \"b\\\"c\"\n</VirtualHost>",
		"iis":    `<configuration><system.applicationHost><sites><site name="a"><application path="/"><virtualDirectory path="/" physicalPath="%SystemDrive%\x" /></application><bindings><binding protocol="http" bindingInformation="*:80:a.test" /></bindings></site></sites></system.applicationHost><location path="a/b"><system.web><authorization><deny users="?" /></authorization></system.web></location></configuration>`,
	}
	for kind, text := range texts {
		for i := 0; i <= len(text); i++ {
			for _, cut := range []string{text[:i], text[i:]} {
				s := &snap.Snapshot{Format: 1, OS: "windows", Servers: []snap.Server{{Kind: kind, Main: "/c/main", Files: []snap.File{{Path: "/c/main", Text: cut}}}},
					FolderConfigs: []snap.File{{Path: "/x/web.config", Text: cut}, {Path: "/x/.htaccess", Text: cut}}}
				sites, _ := conf.Load(s)
				for _, x := range sites {
					x.Extras()
					x.TLSFix()
					for _, u := range []string{"/", "/a/b.sql", "/.env", "/b/x.a"} {
						x.WhyServed(u, "/x/a.sql")
						x.WhyListed(u, "/x")
						x.WhyNoHeader(conf.Header{Name: "A"}, u)
						for _, r := range x.Rules {
							x.WhyRuleFails(r, u)
						}
					}
				}
			}
		}
	}
}
