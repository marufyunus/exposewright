// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marufyunus/exposewright/internal/check"
	"github.com/marufyunus/exposewright/internal/cli"
	"github.com/marufyunus/exposewright/internal/collect"
	"github.com/marufyunus/exposewright/internal/snap"
)

// The tests in this file set up real web servers with planted mistakes, so
// they only run on machines made for that: EXPOSEWRIGHT_TEST=nginx,apache or iis.
func needs(t *testing.T, server string) {
	if !strings.Contains(","+os.Getenv("EXPOSEWRIGHT_TEST")+",", ","+server+",") {
		t.Skip("needs EXPOSEWRIGHT_TEST=" + server)
	}
}

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func command(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

const secret = "hunter2-never-show-this"

// shop is a web folder with private things in it.
func shop(t *testing.T, root string) {
	write(t, root, map[string]string{
		"index.html":           "<html><title>Shop</title><body>Welcome to the shop</body></html>",
		"css/site.css":         "body { color: #123456; }",
		"css/index.html":       "<html>nothing here</html>",
		"old/db.sql":           "-- dump\nCREATE TABLE customers;",
		"old/index.html":       "<html>nothing here</html>",
		".env":                 "DB_PASSWORD=" + secret,
		".git/config":          "[core]\n\trepositoryformatversion = 0",
		".git/HEAD":            "ref: refs/heads/main",
		"files/price list.txt": "Prices 2026",
		"members/list.txt":     "Members of the shop",
		"members/index.html":   "<html>Members only</html>",
		"private/logo.png":     "not really a picture, but private",
		"private/index.html":   "<html>Private</html>",
		"closed/plan.txt":      "The plan",
		"closed/index.html":    "<html>Closed</html>",
	})
}

func scan(t *testing.T, s *snap.Snapshot, url string) *check.Report {
	t.Helper()
	r, err := check.Run(check.Options{URL: url, Address: "127.0.0.1", Rate: 500, Timeout: 15 * time.Second, Ignore: []string{"certificate", "no-https"}}, s)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.MarshalIndent(r, "", "  ")
	t.Logf("%s", raw)
	return r
}

// want is a finding that has to be there, with words from its parts.
type want struct{ id, url, cause, where string }

func expect(t *testing.T, r *check.Report, list []want) {
	t.Helper()
	used := map[int]bool{}
	for _, w := range list {
		found := false
		for i, f := range r.Findings {
			if f.ID == w.id && strings.Contains(strings.Join(f.URLs, " ")+f.Title, w.url) && strings.Contains(f.Cause, w.cause) && strings.Contains(f.Where, w.where) {
				found, used[i] = true, true
			}
		}
		if !found {
			t.Errorf("not found: %+v", w)
		}
	}
	for i, f := range r.Findings {
		if !used[i] {
			t.Errorf("not expected: %s %q %v\n%s\n%s", f.ID, f.Title, f.URLs, f.Cause, f.Where)
		}
	}
}

func backend(t *testing.T, address string) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "the program itself") }))
	t.Cleanup(func() { l.Close() })
}

func noSecrets(t *testing.T, s *snap.Snapshot) {
	raw, _ := json.Marshal(s)
	if bytes.Contains(raw, []byte(secret)) {
		t.Error("a secret got into the snapshot")
	}
}

// lineOf finds the line of a text in a file, to check the places reported.
func lineOf(t *testing.T, file, text string) string {
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range strings.Split(string(raw), "\n") {
		if strings.Contains(l, text) {
			return fmt.Sprintf("line %d", i+1)
		}
	}
	t.Fatalf("%q is not in %s", text, file)
	return ""
}

func TestNginx(t *testing.T) {
	needs(t, "nginx")
	root, err := os.MkdirTemp("/srv", "web")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(root, 0o755)
	t.Cleanup(func() { os.RemoveAll(root) })
	shop(t, root+"/shop")
	write(t, root, map[string]string{
		"shop/old/.htaccess": "Require all denied\n",
		"static/app.js":      "console.log('shop')",
		"notes.txt":          "not for visitors",
		"staging/index.html": "<html>The next version</html>",
		"passwd":             "ann:{PLAIN}" + secret + "\n",
		"clean/index.html":   "<html>Clean</html>",
		"clean/css/a.css":    "p { margin: 0 }",
		"clean/.env":         "A=1",
		"clean/db.sql":       "CREATE TABLE a;",
		"clean/area/x.txt":   "for members",
	})
	command(t, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90", "-subj", "/CN=shop.test",
		"-addext", "subjectAltName=DNS:shop.test,DNS:clean.test", "-keyout", root+"/key.pem", "-out", root+"/cert.pem")
	backend(t, "0.0.0.0:9099")
	backend(t, "127.0.0.1:9098")
	conf := "/etc/nginx/conf.d/exposewright.conf"
	os.Remove("/etc/nginx/sites-enabled/default")
	text := strings.ReplaceAll(`
# password `+secret+`
map $http_x_api_key $ok {
    default 0;
    "`+secret+`" 1;
}
server {
    listen 8081 default_server;
    server_name shop.test;
    root ROOT/shop;
    add_header X-Content-Type-Options nosniff;
    add_header X-Frame-Options SAMEORIGIN always;
    add_header Content-Security-Policy "default-src 'self'";

    location /files/ {
        autoindex on;
    }
    location /static {
        alias ROOT/static/;
    }
    location ^~ /members/ {
        auth_basic "Members";
        auth_basic_user_file ROOT/passwd;
    }
    location /private/ {
        auth_basic "Private";
        auth_basic_user_file ROOT/passwd;
    }
    location /closed/ { deny all; }
    location ~* \.(png|jpg)$ {
        add_header Cache-Control "max-age=86400";
    }
    location /api/ {
        proxy_set_header Authorization "Bearer `+secret+`";
        proxy_pass http://127.0.0.1:9099/;
    }
    location /inner/ { proxy_pass http://127.0.0.1:9098/; }
    location = /status { stub_status; }
}
server {
    listen 8081;
    server_name assets.test;
    root ROOT/shop;
    location ~ ^/(closed|private|old|files|\.) { return 403; }
}
server {
    listen 8081;
    server_name staging.shop.test;
    root ROOT/staging;
}
server {
    listen 8443 ssl;
    server_name clean.test;
    root ROOT/clean;
    ssl_certificate ROOT/cert.pem;
    ssl_certificate_key ROOT/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options SAMEORIGIN always;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header Content-Security-Policy "default-src 'self'" always;
    location ~ /\.(?!well-known) { deny all; }
    location ~* \.(sql|bak)$ { deny all; }
    location ^~ /area/ { auth_basic "Area"; auth_basic_user_file ROOT/passwd; }
    location /inner/ { proxy_pass http://127.0.0.1:9098/; }
}
`, "ROOT", root)
	if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	command(t, "nginx", "-t")
	exec.Command("nginx", "-s", "stop").Run()
	time.Sleep(time.Second)
	command(t, "nginx")
	t.Cleanup(func() { exec.Command("nginx", "-s", "stop").Run(); time.Sleep(time.Second); os.Remove(conf) })

	s, err := collect.Local()
	if err != nil {
		t.Fatal(err)
	}
	noSecrets(t, s)
	r := scan(t, s, "http://shop.test:8081")
	expect(t, r, []want{
		{"exposed-file", "/old/db.sql", "nginx does not read .htaccess", conf},
		{"exposed-file", "/.env", "serves the file", conf},
		{"exposed-file", "/.git/config", "serves the file", conf},
		{"folder-listing", "/files/", "autoindex", lineOf(t, conf, "autoindex on")},
		{"alias-trap", "/static../static/app.js", "no slash", lineOf(t, conf, "location /static")},
		{"open-rule", "/private/logo.png", "Pattern locations win", lineOf(t, conf, "location /private/")},
		{"open-rule", "through the site assets.test", "Both sites use the same folder", conf},
		{"backend-open", "9099", "listens on all addresses", lineOf(t, conf, "9099")},
		{"forgotten-site", "staging.shop.test", "", conf},
		{"forgotten-site", "assets.test", "", conf},
		{"status-page", "/status", "stub_status", lineOf(t, conf, "stub_status")},
		{"lost-header", "/private/logo.png", "drops all the ones", lineOf(t, conf, "Cache-Control")},
	})
	expect(t, scan(t, s, "https://clean.test:8443"), nil)
	if _, err := check.Run(check.Options{URL: "http://other.test:8081", Address: "127.0.0.1", Rate: 100, Timeout: time.Second}, s); err == nil {
		t.Error("a site that is not on this server was tested")
	}
	overSSH(t, "http://shop.test:8081")

	// The suggested changes have to work.
	for _, f := range r.Findings {
		_, lines, _ := strings.Cut(f.Fix, "\n")
		switch f.ID {
		case "exposed-file":
			if strings.Contains(f.Fix, "above") || strings.Count(text, lines) == 0 {
				text = strings.Replace(text, "    location /files/ {", lines+"\n    location /files/ {", 1)
			}
		case "alias-trap":
			text = strings.Replace(text, "location /static {", f.Fix, 1)
		case "open-rule":
			if strings.HasPrefix(lines, "location") {
				text = strings.Replace(text, "location /private/ {", lines, 1)
			}
		case "folder-listing":
			text = strings.Replace(text, "autoindex on;", f.Fix, 1)
		case "status-page":
			text = strings.Replace(text, "stub_status;", "stub_status; "+f.Fix, 1)
		case "lost-header":
			text = strings.Replace(text, `add_header Cache-Control "max-age=86400";`, `add_header Cache-Control "max-age=86400";`+"\n"+f.Fix, 1)
		}
	}
	os.WriteFile(conf, []byte(text), 0o644)
	command(t, "nginx", "-t")
	command(t, "nginx", "-s", "reload")
	time.Sleep(time.Second)
	if s, err = collect.Local(); err != nil {
		t.Fatal(err)
	}
	expect(t, scan(t, s, "http://shop.test:8081"), []want{
		{"open-rule", "through the site assets.test", "", ""},
		{"backend-open", "9099", "", ""},
		{"forgotten-site", "staging.shop.test", "", conf},
		{"forgotten-site", "assets.test", "", conf},
	})
}

func overSSH(t *testing.T, url string) {
	login := os.Getenv("EXPOSEWRIGHT_TEST_SSH")
	if login == "" {
		return
	}
	var out, problems bytes.Buffer
	if code := cli.Main([]string{url, login, "--address", "127.0.0.1", "--rate", "500"}, "test", &out, &problems); code != 1 {
		t.Errorf("over SSH the exit code is %d: %s", code, problems.String())
	}
	t.Log(out.String())
	if !strings.Contains(out.String(), "a database backup") {
		t.Error("the report over SSH misses a finding")
	}
}

func TestApache(t *testing.T) {
	needs(t, "apache")
	root, err := os.MkdirTemp("/srv", "web")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(root, 0o755)
	t.Cleanup(func() { os.RemoveAll(root) })
	shop(t, root+"/shop")
	write(t, root, map[string]string{
		"shop/old/.htaccess":   "Require all denied\n",
		"clean/index.html":     "<html>Clean</html>",
		"clean/css/a.css":      "p { margin: 0 }",
		"clean/.env":           "A=1",
		"clean/area/x.txt":     "for members",
		"clean/area/.htaccess": "Require all denied\n",
		"clean/old/db.sql":     "CREATE TABLE a;",
		"clean/old/.htaccess":  "<Files \"*.sql\">\nRequire all denied\n</Files>\n",
		"passwd":               "ann:" + secret + "\n",
	})
	conf := "/etc/apache2/sites-enabled/exposewright.conf"
	os.Remove("/etc/apache2/sites-enabled/000-default.conf")
	os.WriteFile("/etc/apache2/ports.conf", []byte("Listen 8091\nListen 8092\n"), 0o644)
	text := strings.ReplaceAll(`# password `+secret+`
<VirtualHost *:8091>
    ServerName shop.test
    DocumentRoot "ROOT/shop"
    SetEnv API_TOKEN `+secret+`
    Alias "/extra" "ROOT/shop"
    <Directory "ROOT/shop">
        Options Indexes FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>
    <Location "/closed">
        Require all denied
    </Location>
    <Directory "ROOT/shop/members">
        AuthType Basic
        AuthName "Members"
        AuthUserFile ROOT/passwd
        Require valid-user
    </Directory>
    <Location "/info">
        SetHandler server-status
    </Location>
    Header set X-Content-Type-Options nosniff
    TraceEnable on
</VirtualHost>
<VirtualHost *:8092>
    ServerName clean.test
    DocumentRoot "ROOT/clean"
    <Directory "ROOT/clean">
        Options FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    <FilesMatch "^\.">
        Require all denied
    </FilesMatch>
    Header always set X-Content-Type-Options nosniff
    Header always set X-Frame-Options SAMEORIGIN
    Header always set Content-Security-Policy "default-src 'self'"
    TraceEnable off
</VirtualHost>
`, "ROOT", root)
	if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	command(t, "a2enmod", "headers", "status", "alias", "auth_basic", "authn_file", "authz_user")
	command(t, "apache2ctl", "configtest")
	command(t, "apache2ctl", "restart")
	time.Sleep(2 * time.Second)
	t.Cleanup(func() { exec.Command("apache2ctl", "stop").Run(); os.Remove(conf); time.Sleep(time.Second) })

	s, err := collect.Local()
	if err != nil {
		t.Fatal(err)
	}
	noSecrets(t, s)
	r := scan(t, s, "http://shop.test:8091")
	expect(t, r, []want{
		{"exposed-file", "/old/db.sql", "AllowOverride is None", lineOf(t, conf, "AllowOverride None")},
		{"exposed-file", "/.env", "Apache serves it", conf},
		{"exposed-file", "/.git/config", "Apache serves it", conf},
		{"folder-listing", "/files/", "Indexes", lineOf(t, conf, "Options Indexes")},
		{"open-rule", "/extra/closed/plan.txt", "second address", lineOf(t, conf, "Alias")},
		{"status-page", "/info", "", lineOf(t, conf, "<Location \"/info\"")},
		{"missing-headers", "X-Frame-Options", "", conf},
		{"trace-method", "", "TRACE", conf},
	})
	expect(t, scan(t, s, "http://clean.test:8092"), nil)

	// The suggested changes have to work.
	for _, f := range r.Findings {
		fix := f.Fix
		switch f.ID {
		case "folder-listing":
			text = strings.Replace(text, "Options Indexes FollowSymLinks", fix, 1)
			continue
		case "open-rule":
			fix = strings.Replace(fix, "# move the rules of the Location section here", "Require all denied", 1)
		case "status-page":
			text = strings.Replace(text, "SetHandler server-status", "SetHandler server-status\n    Require ip 192.0.2.10", 1)
			continue
		case "trace-method":
			text = strings.Replace(text, "TraceEnable on", fix, 1)
			continue
		}
		text = strings.Replace(text, "    ServerName shop.test\n", "    ServerName shop.test\n"+fix+"\n", 1)
	}
	os.WriteFile(conf, []byte(text), 0o644)
	command(t, "apache2ctl", "configtest")
	command(t, "apache2ctl", "restart")
	time.Sleep(2 * time.Second)
	if s, err = collect.Local(); err != nil {
		t.Fatal(err)
	}
	after := scan(t, s, "http://shop.test:8091")
	for _, f := range after.Findings {
		if f.ID != "missing-headers" { // a Content-Security-Policy has no ready line
			t.Errorf("still there after the fix: %s %v", f.Title, f.URLs)
		}
	}
}

func TestIIS(t *testing.T) {
	needs(t, "iis")
	root := `C:\inetpub\exposewright`
	os.RemoveAll(root)
	shop(t, root+`\shop`)
	write(t, root, map[string]string{
		"extra/backup-2026.zip": "PK not really",
		"shop/web.config": `<?xml version="1.0"?>
<configuration>
  <!-- password ` + secret + ` -->
  <appSettings><add key="Mail" value="` + secret + `" /></appSettings>
  <connectionStrings><add name="db" connectionString="Server=x;Password=` + secret + `" /></connectionStrings>
  <location path="members">
    <system.web>
      <authorization>
        <deny users="?" />
      </authorization>
    </system.web>
  </location>
  <system.web>
    <customErrors mode="Off" />
    <trace enabled="true" localOnly="false" />
    <machineKey validationKey="` + strings.Repeat("AB", 64) + `" decryptionKey="` + strings.Repeat("CD", 32) + `" validation="HMACSHA256" />
  </system.web>
  <system.webServer>
    <directoryBrowse enabled="true" />
    <staticContent>
      <mimeMap fileExtension=".*" mimeType="application/octet-stream" />
      <mimeMap fileExtension="." mimeType="application/octet-stream" />
    </staticContent>
    <security>
      <requestFiltering>
        <hiddenSegments><add segment="closed" /></hiddenSegments>
      </requestFiltering>
    </security>
  </system.webServer>
</configuration>`,
		"clean/index.html":   "<html>Clean</html>",
		"clean/css/a.css":    "p { margin: 0 }",
		"clean/.env":         "A=1",
		"clean/db.sql":       "CREATE TABLE a;",
		"clean/area/x.txt":   "for members",
		"clean/old/site.zip": "PK not really either",
		"clean/web.config": `<configuration>
  <system.webServer>
    <httpProtocol><customHeaders>
      <add name="X-Content-Type-Options" value="nosniff" />
      <add name="X-Frame-Options" value="SAMEORIGIN" />
      <add name="Content-Security-Policy" value="default-src 'self'" />
    </customHeaders></httpProtocol>
    <security><requestFiltering>
      <hiddenSegments><add segment="area" /><add segment="old" /></hiddenSegments>
    </requestFiltering></security>
  </system.webServer>
</configuration>`,
	})
	command(t, "powershell", "-NoProfile", "-Command", `$ErrorActionPreference='Stop'
Import-Module WebAdministration
foreach ($n in 'ew-shop','ew-clean') { if (Test-Path "IIS:\Sites\$n") { Remove-Website $n } }
New-Website -Name ew-shop -Port 8101 -HostHeader shop.test -PhysicalPath C:\inetpub\exposewright\shop | Out-Null
New-WebVirtualDirectory -Site ew-shop -Name extra -PhysicalPath C:\inetpub\exposewright\extra | Out-Null
New-Website -Name ew-clean -Port 8102 -HostHeader clean.test -PhysicalPath C:\inetpub\exposewright\clean | Out-Null
Start-Service W3SVC
foreach ($n in 'ew-shop','ew-clean') { if ((Get-Website $n).State -ne 'Started') { Start-Website $n } }`)
	time.Sleep(3 * time.Second)
	web := `shop\web.config`
	var last *check.Report
	for _, by := range []string{"powershell", "python"} {
		t.Run(by, func(t *testing.T) {
			s := collectWith(t, by)
			noSecrets(t, s)
			last = scan(t, s, "http://shop.test:8101")
			expect(t, last, []want{
				{"exposed-file", "/old/db.sql", "mimeMap", lineOf(t, root+`\`+web, `".*"`)},
				{"exposed-file", "/.env", "mimeMap", lineOf(t, root+`\`+web, `".*"`)},
				{"exposed-file", "/.git/config", "without an extension", lineOf(t, root+`\`+web, `"."`)},
				{"exposed-file", "/extra/backup-2026.zip", "IIS allows downloads of the type .zip", "applicationHost.config"},
				{"folder-listing", "/files/", "browsing", lineOf(t, root+`\`+web, "directoryBrowse")},
				{"open-rule", "/members/list.txt", "only cover ASP.NET", lineOf(t, root+`\`+web, "<authorization>")},
				{"trace", "/trace.axd", "localOnly", lineOf(t, root+`\`+web, "<trace")},
				{"detailed-errors", ".aspx", "customErrors", lineOf(t, root+`\`+web, "<customErrors")},
				{"fixed-machine-key", "", "machineKey", lineOf(t, root+`\`+web, "<machineKey")},
				{"missing-headers", "", "", "applicationHost.config"},
			})
			expect(t, scan(t, s, "http://clean.test:8102"), nil)
		})
	}

	// The suggested changes have to work.
	raw, _ := os.ReadFile(root + `\` + web)
	text, segments, types := string(raw), "", ""
	between := func(text, from, to string) string {
		_, rest, _ := strings.Cut(text, from)
		inner, _, _ := strings.Cut(rest, to)
		return inner
	}
	for _, f := range last.Findings {
		switch f.ID {
		case "exposed-file":
			segments += between(f.Fix, "<hiddenSegments>", "</hiddenSegments>")
			types += between(f.Fix, "<fileExtensions>", "</fileExtensions>")
		case "open-rule":
			text = strings.Replace(text, `<location path="members">`, `<location path="members"><system.webServer><security><authorization>`+
				between(f.Fix, "<authorization>", "</authorization>")+`</authorization></security></system.webServer>`, 1)
		case "folder-listing":
			text = strings.Replace(text, `<directoryBrowse enabled="true" />`, `<directoryBrowse enabled="false" />`, 1)
		case "trace":
			text = strings.Replace(text, `<trace enabled="true" localOnly="false" />`, f.Fix, 1)
		case "detailed-errors":
			text = strings.Replace(text, `<customErrors mode="Off" />`, f.Fix, 1)
		case "missing-headers":
			text = strings.Replace(text, "<staticContent>", between(f.Fix, "<system.webServer>", "</system.webServer>")+"<staticContent>", 1)
		}
	}
	text = strings.Replace(text, `<add segment="closed" />`, `<add segment="closed" />`+segments, 1)
	text = strings.Replace(text, "<requestFiltering>", "<requestFiltering><fileExtensions>"+types+"</fileExtensions>", 1)
	os.WriteFile(root+`\`+web, []byte(text), 0o644)
	time.Sleep(3 * time.Second)
	request, _ := http.NewRequest("GET", "http://127.0.0.1:8101/", nil)
	request.Host = "shop.test:8101"
	if answer, err := http.DefaultClient.Do(request); err != nil || answer.StatusCode != 200 {
		body, _ := io.ReadAll(answer.Body)
		t.Fatalf("a suggested change broke the site:\n%s\n%s", text, body)
	}
	expect(t, scan(t, collectWith(t, "powershell"), "http://shop.test:8101"), []want{
		{"fixed-machine-key", "", "machineKey", ""},
		{"missing-headers", "Content-Security-Policy", "", ""},
	})
}

// collectWith runs a script by itself on this machine, the way someone without
// SSH or WinRM would.
func collectWith(t *testing.T, by string, args ...string) *snap.Snapshot {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "server.json")
	if by == "powershell" {
		name := filepath.Join(dir, "collect.ps1")
		os.WriteFile(name, []byte(collect.PowerShell()), 0o644)
		more := append([]string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", name, "-Out", file}, args...)
		t.Log(command(t, "powershell", more...))
	} else {
		name := filepath.Join(dir, "collect.py")
		os.WriteFile(name, []byte(collect.Python()), 0o644)
		t.Log(command(t, "python", append([]string{name, "--out", file}, args...)...))
	}
	s, err := snap.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestWindowsNginx covers nginx on Windows, with both scripts and with the
// way that --local and --via use.
func TestWindowsNginx(t *testing.T) {
	needs(t, "winnginx")
	found, _ := filepath.Glob(`C:\tools\nginx*\nginx.exe`)
	if len(found) == 0 {
		t.Skip("nginx is not installed here")
	}
	home := `C:\nginx-exposewright`
	os.RemoveAll(home)
	command(t, "powershell", "-NoProfile", "-Command", "Copy-Item -Recurse '"+filepath.Dir(found[0])+"' '"+home+"'")
	shop(t, home+`\shop`)
	conf := home + `\conf\nginx.conf`
	os.WriteFile(conf, []byte(`events {}
http {
    server {
        listen 8111;
        server_name shop.test;
        root C:/nginx-exposewright/shop;
        location /members/ { deny all; }
        location ~ /\.git { deny all; }
        location /closed/ { deny all; }
        location /private/ { deny all; }
    }
}
`), 0o644)
	web := exec.Command(home+`\nginx.exe`, "-p", home)
	web.Dir = home
	if err := web.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { exec.Command("taskkill", "/f", "/im", "nginx.exe").Run() })
	time.Sleep(2 * time.Second)
	snapshots := map[string]*snap.Snapshot{
		"powershell": collectWith(t, "powershell", "-Config", conf),
		"python":     collectWith(t, "python", "--config", conf),
	}
	local, err := collect.Local()
	if err != nil {
		t.Fatal(err)
	}
	snapshots["local"] = local
	for name, s := range snapshots {
		t.Run(name, func(t *testing.T) {
			// IIS runs on the same machine and is not what this test is about.
			for i, v := range s.Servers {
				if v.Kind == "nginx" {
					s.Servers = s.Servers[i : i+1]
					break
				}
			}
			expect(t, scan(t, s, "http://shop.test:8111"), []want{
				{"exposed-file", "/old/db.sql", "serves the file", "nginx.conf"},
				{"exposed-file", "/.env", "serves the file", "nginx.conf"},
				{"missing-headers", "", "", "nginx.conf"},
			})
		})
	}
}

// TestWindowsRemote reads the IIS of this machine over PowerShell remoting and
// over SSH, as if it were another one.
func TestWindowsRemote(t *testing.T) {
	for _, by := range []string{"winrm", "winssh"} {
		t.Run(by, func(t *testing.T) {
			needs(t, by)
			var s *snap.Snapshot
			var err error
			if by == "winrm" {
				s, err = collect.WinRM("localhost", "")
			} else {
				for range 15 { // it once stopped now and then
					if s, err = collect.SSH(os.Getenv("EXPOSEWRIGHT_TEST_SSH"), ""); err != nil {
						break
					}
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			iis := false
			for _, v := range s.Servers {
				iis = iis || v.Kind == "iis" && len(v.Files) > 0
			}
			if !iis || !s.Admin {
				t.Errorf("IIS found: %v, administrator: %v, notes: %v", iis, s.Admin, s.Notes)
			}
		})
	}
}

func TestWindowsApache(t *testing.T) {
	needs(t, "winapache")
	found, _ := filepath.Glob(`C:\tools\Apache*\bin\httpd.exe`)
	if len(found) == 0 {
		t.Skip("Apache is not installed here")
	}
	home := filepath.Dir(filepath.Dir(found[0]))
	root := `C:\apache-exposewright`
	os.RemoveAll(root)
	shop(t, root+`\shop`)
	conf := root + `\httpd.conf`
	os.WriteFile(conf, []byte(`ServerRoot "`+filepath.ToSlash(home)+`"
Listen 8121
ServerName shop.test
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule dir_module modules/mod_dir.so
LoadModule mime_module modules/mod_mime.so
DocumentRoot "C:/apache-exposewright/shop"
ErrorLog "C:/apache-exposewright/error.log"
PidFile "C:/apache-exposewright/httpd.pid"
TraceEnable off
<Directory "C:/apache-exposewright/shop">
    AllowOverride None
    Require all granted
</Directory>
<DirectoryMatch "/\.git">
    Require all denied
</DirectoryMatch>
<Location "/closed">
    Require all denied
</Location>
`), 0o644)
	web := exec.Command(found[0], "-f", conf)
	if err := web.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { exec.Command("taskkill", "/f", "/im", "httpd.exe").Run() })
	time.Sleep(3 * time.Second)
	for _, by := range []string{"powershell", "python"} {
		t.Run(by, func(t *testing.T) {
			flag := map[string]string{"powershell": "-Config", "python": "--config"}[by]
			s := collectWith(t, by, flag, conf)
			for i, v := range s.Servers {
				if v.Kind == "apache" {
					s.Servers = s.Servers[i : i+1]
					break
				}
			}
			expect(t, scan(t, s, "http://shop.test:8121"), []want{
				{"exposed-file", "/old/db.sql", "Apache serves it", "httpd.conf"},
				{"exposed-file", "/.env", "Apache serves it", "httpd.conf"},
				{"open-rule", "/Closed/plan.txt", "capital letters", "line 18"},
				{"missing-headers", "", "", "httpd.conf"},
			})
		})
	}
}
