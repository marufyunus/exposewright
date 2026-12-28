// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package check

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/marufyunus/exposewright/internal/conf"
	"github.com/marufyunus/exposewright/internal/probe"
)

// ahead replaces the cause when something in front of the server answers.
func (s *scan) ahead(c conf.Cause) conf.Cause {
	if s.front {
		return conf.Cause{Text: "This comes from the proxy or CDN at " + s.door.Address + ", not from " + s.snap.Host, Fix: "Change it in the settings of the proxy or CDN"}
	}
	return c
}

func (s *scan) encryption() {
	if !s.door.TLS {
		s.step(false, "Encryption: this address uses plain http")
		other := *s.door
		other.TLS, other.Port = true, 443
		cause := conf.Cause{Text: "This site has no certificate, or visitors are not sent to https", Fix: "Get a certificate, for example a free one from Let's Encrypt, and send all http visitors to https"}
		if s.site != nil {
			cause.Pos = s.site.Pos
		}
		s.add(Finding{ID: "no-https", Severity: "medium", Title: "The site works without encryption", URLs: []string{s.door.URL("/")},
			Detail: "Anyone on the way can read and change what visitors send", Proof: fmt.Sprintf("GET / over http returned %d", s.home.Status)}, cause)
		return
	}
	state, err := s.door.Handshake(0)
	if err != nil {
		s.note("The certificate could not be read: %v", err)
		return
	}
	good := true
	leaf := state.PeerCertificates[0]
	left := time.Until(leaf.NotAfter)
	certificate := func(severity, title, proof, fix string) {
		good = false
		s.add(Finding{ID: "certificate", Severity: severity, Title: title, URLs: []string{s.door.URL("/")}, Proof: proof}, s.ahead(conf.Cause{Text: "The certificate for " + strings.Join(leaf.DNSNames, ", ") + ", issued by " + leaf.Issuer.CommonName, Fix: fix}))
	}
	if left < 0 {
		certificate("high", "The certificate has run out", "It was valid until "+leaf.NotAfter.Format("2 January 2006"), "Renew the certificate, and check why this did not happen by itself")
	} else if left < 14*24*time.Hour {
		certificate("medium", "The certificate runs out soon", "It is valid until "+leaf.NotAfter.Format("2 January 2006"), "Renew the certificate, and check why this did not happen by itself")
	}
	if err := leaf.VerifyHostname(s.door.Host); err != nil {
		certificate("high", "The certificate belongs to another name", err.Error(), "Get a certificate for "+s.door.Host)
	} else if left > 0 {
		pool := x509.NewCertPool()
		for _, c := range state.PeerCertificates[1:] {
			pool.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Intermediates: pool}); err != nil {
			certificate("medium", "Browsers will not trust the certificate", err.Error(), "Use a certificate from a public authority, and send the whole chain")
		}
	}
	var old []string
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		if _, err := s.door.Handshake(v); err == nil {
			old = append(old, tls.VersionName(v))
		}
	}
	if len(old) > 0 {
		good = false
		cause := conf.Cause{Text: "The server still allows them", Fix: "Allow TLS 1.2 and 1.3 only"}
		if s.site != nil {
			cause = s.ahead(s.site.TLSFix())
		}
		s.add(Finding{ID: "old-tls", Severity: "medium", Title: "Old encryption is still accepted", URLs: []string{s.door.URL("/")},
			Proof: "A connection with " + strings.Join(old, " and one with ") + " worked"}, cause)
	}
	plain := *s.door
	plain.TLS, plain.Port = false, 80
	if s.plain != nil {
		plain = *s.plain
	}
	if s.door.Port == 443 || s.plain != nil {
		if r, err := plain.Get("/"); err == nil && r.Status < 300 {
			good = false
			cause := conf.Cause{Text: "Visitors who come over http stay there", Fix: "Send all http visitors to https"}
			if other, ok := conf.Pick(s.sites, plain.Host, plain.Port, false); ok {
				cause.Pos = other.Pos
				if other.Kind == "nginx" {
					cause.Fix = "return 301 https://$host$request_uri;"
				} else if other.Kind == "apache" {
					cause.Fix = "Redirect permanent / https://" + s.door.Host + "/"
				}
			}
			s.add(Finding{ID: "http-stays", Severity: "medium", Title: "The site also works without encryption", URLs: []string{plain.URL("/")},
				Proof: fmt.Sprintf("GET / over http returned %d instead of leading to https", r.Status)}, cause)
		}
	}
	if good {
		s.step(true, "Encryption: %s, certificate valid for %d more days", tls.VersionName(state.Version), int(left.Hours()/24))
	} else {
		s.step(false, "Encryption: %s, with problems", tls.VersionName(state.Version))
	}
}

var wanted = []struct{ name, value, why string }{
	{"Strict-Transport-Security", "max-age=31536000", "keeps browsers on https"},
	{"X-Content-Type-Options", "nosniff", "stops browsers from guessing file types"},
	{"X-Frame-Options", "SAMEORIGIN", "stops other sites from putting this one in a frame"},
	{"Content-Security-Policy", "", "limits where scripts may come from"},
}

// headers compares the security headers that are set with those that arrive.
func (s *scan) headers() {
	page, target := s.home, "/"
	for range 3 { // follow the start page as long as it stays on this site
		to, err := url.Parse(page.Header.Get("Location"))
		if page.Status < 300 || page.Status > 399 || err != nil || to.Host != "" && to.Hostname() != s.door.Host || to.Path == "" {
			break
		}
		r, err := s.door.Get(to.RequestURI())
		if err != nil {
			break
		}
		page, target = r, to.RequestURI()
	}
	set := map[string]conf.Header{}
	if s.site != nil && !s.front {
		for _, h := range s.site.Headers {
			for _, w := range wanted {
				if strings.EqualFold(h.Name, w.name) {
					set[w.name] = h
				}
			}
		}
	}
	lost := 0
	arrives := func(r *probe.Response, name string) bool {
		return r.Header.Get(name) != "" || name == "X-Frame-Options" && strings.Contains(r.Header.Get("Content-Security-Policy"), "frame-ancestors")
	}
	report := func(r *probe.Response, at string) {
		for _, w := range wanted {
			h, ok := set[w.name]
			if !ok || r.Status != 200 || arrives(r, w.name) || w.name == "Strict-Transport-Security" && !s.door.TLS {
				continue
			}
			lost++
			s.add(Finding{ID: "lost-header", Severity: "medium", Title: "The header " + w.name + " is set, but does not arrive everywhere",
				Detail: "It " + w.why, URLs: []string{s.door.URL(at)}, Proof: "GET " + at + " came back without it"}, s.site.WhyNoHeader(h, at))
		}
	}
	report(page, target)
	if len(set) > 0 {
		for _, x := range s.samples(s.site, 10) {
			if r, err := s.door.Get(x.url); err == nil {
				report(r, x.url)
			}
		}
	}
	var missing []string
	var ready [][2]string
	for _, w := range wanted {
		if _, ok := set[w.name]; ok || arrives(page, w.name) || w.name == "Strict-Transport-Security" && !s.door.TLS {
			continue
		}
		missing = append(missing, w.name)
		if w.value != "" {
			ready = append(ready, [2]string{w.name, w.value})
		}
	}
	if len(missing) > 0 && page.Status == 200 && strings.Contains(page.Header.Get("Content-Type"), "html") {
		cause := conf.Cause{Text: "Nothing sets them"}
		for _, h := range ready {
			cause.Fix += h[0] + ": " + h[1] + "\n"
		}
		cause.Fix = strings.TrimSpace(cause.Fix)
		if s.site != nil && len(ready) > 0 {
			cause.Fix = s.site.HeaderFix(ready)
		}
		if s.site != nil {
			cause.Pos = s.site.Pos
			cause = s.ahead(cause)
		}
		detail := ""
		if contains(missing, "Content-Security-Policy") {
			detail = "A Content-Security-Policy has to be written for the site, so there is no ready line for it"
		}
		s.add(Finding{ID: "missing-headers", Severity: "low", Title: "The start page has no " + strings.Join(missing, ", "), Detail: detail,
			URLs: []string{s.door.URL(target)}, Proof: "GET " + target + " came back without"}, cause)
	}
	switch {
	case lost > 0:
		s.step(false, "Security headers: some are set but get lost")
	case len(missing) > 0:
		s.step(false, "Security headers: %d of %d are missing", len(missing), len(wanted))
	default:
		s.step(true, "Security headers: all arrive")
	}
}

// methods looks for request methods that a website rarely needs.
func (s *scan) methods() {
	if r, err := s.door.Do("OPTIONS", "/", 1024); err == nil {
		allowed := r.Header.Get("Allow") + "," + r.Header.Get("Public")
		if r.Header.Get("DAV") != "" || strings.Contains(allowed, "PROPFIND") {
			s.add(Finding{ID: "webdav", Severity: "medium", Title: "WebDAV is on, which is made for changing files over the web", URLs: []string{s.door.URL("/")},
				Proof: "OPTIONS / lists " + strings.Trim(allowed, ",")}, s.ahead(conf.Cause{Text: "The server offers WebDAV for the whole site", Fix: "Turn WebDAV off if nobody uses it"}))
		}
	}
	word := random()
	if r, err := s.door.Do(http.MethodTrace, "/", 4096, "X-Check", word); err == nil && r.Status == 200 && bytes.Contains(r.Body, []byte(word)) {
		fix := map[string]string{"apache": "TraceEnable off", "iis": "<requestFiltering>\n  <verbs>\n    <add verb=\"TRACE\" allowed=\"false\" />\n  </verbs>\n</requestFiltering>"}
		c := conf.Cause{Text: "The method TRACE is on"}
		if s.site != nil {
			c.Pos, c.Fix = s.site.Pos, fix[s.site.Kind]
		}
		s.add(Finding{ID: "trace-method", Severity: "low", Title: "The server repeats requests back (TRACE)", URLs: []string{s.door.URL("/")},
			Proof: "TRACE / returned the headers that were sent, including those a proxy adds"}, s.ahead(c))
	}
}
