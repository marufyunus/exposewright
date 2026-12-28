// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package check compares what a server is set up to do with what a stranger
// can really get from it.
package check

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marufyunus/exposewright/internal/conf"
	"github.com/marufyunus/exposewright/internal/probe"
	"github.com/marufyunus/exposewright/internal/snap"
)

// Finding is one problem. It has a proof if it was seen from outside.
type Finding struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
	URLs     []string `json:"urls,omitempty"`
	Proof    string   `json:"proof,omitempty"`
	Cause    string   `json:"cause,omitempty"`
	Where    string   `json:"where,omitempty"`
	Fix      string   `json:"fix,omitempty"`
	New      bool     `json:"new,omitempty"`
}

// Step is one kind of check and how it went.
type Step struct {
	OK   bool   `json:"ok"`
	Text string `json:"text"`
}

// Report is everything that a scan found.
type Report struct {
	Target   string    `json:"target"`
	Address  string    `json:"address"`
	Server   string    `json:"server,omitempty"`
	Inside   string    `json:"inside,omitempty"`
	Time     string    `json:"time"`
	Requests int64     `json:"requests"`
	Steps    []Step    `json:"steps"`
	Findings []Finding `json:"findings"`
	Notes    []string  `json:"notes,omitempty"`
}

// Options are the choices of the user.
type Options struct {
	URL     string
	Address string // connect here instead of looking the name up
	Origin  string // public address of the server behind a proxy
	Rate    int
	Timeout time.Duration
	Local   bool
	Ignore  []string
}

type scan struct {
	Options
	snap   *snap.Snapshot
	sites  []*conf.Site
	site   *conf.Site
	door   *probe.Client // the address that was asked for
	plain  *probe.Client // the same site over http, if it doesn't lead to https
	front  bool          // something else answers for the server
	home   *probe.Response
	miss   *probe.Response // what a missing page looks like
	report *Report
	mu     sync.Mutex
}

func (s *scan) note(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	text := fmt.Sprintf(format, args...)
	for _, n := range s.report.Notes {
		if n == text {
			return
		}
	}
	s.report.Notes = append(s.report.Notes, text)
}

func (s *scan) step(ok bool, format string, args ...any) {
	s.report.Steps = append(s.report.Steps, Step{ok, fmt.Sprintf(format, args...)})
}

// add records a finding. The same problem with the same cause at another
// address joins the first one.
func (s *scan) add(f Finding, c conf.Cause) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.Text != "" {
		f.Cause, f.Where, f.Fix = c.Text, c.Pos.String(), c.Fix
	}
	for _, i := range s.Ignore {
		if i == f.ID || len(f.URLs) > 0 && i == f.URLs[0] {
			return
		}
	}
	for i := range s.report.Findings {
		g := &s.report.Findings[i]
		if g.ID == f.ID && g.Title == f.Title && g.Where == f.Where && g.Cause == f.Cause && g.Fix == f.Fix {
			for _, u := range f.URLs {
				if !contains(g.URLs, u) {
					g.URLs = append(g.URLs, u)
				}
			}
			return
		}
	}
	s.report.Findings = append(s.report.Findings, f)
}

func contains(list []string, item string) bool {
	for _, i := range list {
		if i == item {
			return true
		}
	}
	return false
}

// each works on many items, a few at a time.
func each[T any](items []T, work func(T)) {
	var wg sync.WaitGroup
	queue := make(chan T)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range queue {
				work(i)
			}
		}()
	}
	for _, i := range items {
		queue <- i
	}
	close(queue)
	wg.Wait()
}

func random() string { return "exposewright-" + strconv.FormatUint(rand.Uint64(), 36) }

var errSilent = errors.New("does not answer")

// Run does the whole scan. The snapshot may be nil, for a look from outside
// only. Without a scheme it tries https first, and then http.
func Run(o Options, inside *snap.Snapshot) (*Report, error) {
	if strings.Contains(o.URL, "://") {
		return run(o, inside)
	}
	name := o.URL
	o.URL = "https://" + name
	r, err := run(o, inside)
	if !errors.Is(err, errSilent) {
		return r, err
	}
	o.URL = "http://" + name
	if r, plain := run(o, inside); plain == nil {
		return r, nil
	}
	return nil, err
}

func run(o Options, inside *snap.Snapshot) (*Report, error) {
	u, err := url.Parse(o.URL)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("this is not the address of a website: " + o.URL)
	}
	s := &scan{Options: o, snap: inside, report: &Report{Time: time.Now().UTC().Format(time.RFC3339), Findings: []Finding{}}}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = map[string]int{"http": 80, "https": 443}[u.Scheme]
	}
	limit := probe.NewLimit(o.Rate)
	s.door = &probe.Client{Address: o.Address, Port: port, TLS: u.Scheme == "https", Host: u.Hostname(), Timeout: o.Timeout, Limit: limit}
	s.report.Target = s.door.URL("")
	if s.door.Address == "" {
		ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
		defer cancel()
		found, err := net.DefaultResolver.LookupHost(ctx, u.Hostname())
		if err != nil {
			return nil, fmt.Errorf("the name %s has no address: %w", u.Hostname(), err)
		}
		s.door.Address = found[0]
	}
	s.report.Address = s.door.Address

	if inside != nil {
		if err := s.meet(); err != nil {
			return nil, err
		}
	}
	if s.home, err = s.door.Get("/"); err != nil {
		return nil, fmt.Errorf("%s %w: %v", s.door.URL("/"), errSilent, err)
	}
	if s.miss, err = s.door.Get("/" + random()); err != nil {
		return nil, err
	}
	if inside != nil {
		if err := s.identify(); err != nil {
			return nil, err
		}
	}
	if s.home.Status >= 400 {
		s.note("The start page returned %d, so the checks of its headers say little", s.home.Status)
	}
	s.encryption()
	if s.site != nil {
		s.files()
		s.listings()
		s.rules()
		s.traps()
		s.around()
		s.others()
		s.extras()
	}
	s.headers()
	s.methods()

	if inside == nil {
		s.note("This was a look from outside only. With --via, --local or --snapshot it also finds private files, broken rules and ways around a proxy, and names the cause")
	} else {
		if !inside.Admin {
			s.note("The script did not run as administrator or root, so parts of the configuration or some folders may be missing")
		}
		for _, n := range inside.Notes {
			s.note("%s", n)
		}
	}
	if o.Local {
		s.note("This ran on the server itself, so a firewall or proxy between it and the visitors may not show. Run it from another machine with --snapshot for the real view")
	}
	if n := limit.Refused.Load(); n > 0 {
		s.note("The site refused %d requests as too many, so some checks may have missed something. Try a lower --rate", n)
	}
	s.report.Requests = limit.Requests.Load()
	order := map[string]int{"high": 0, "medium": 1, "low": 2}
	for _, f := range s.report.Findings {
		sort.Strings(f.URLs)
	}
	sort.SliceStable(s.report.Findings, func(i, j int) bool {
		a, b := s.report.Findings[i], s.report.Findings[j]
		if order[a.Severity] != order[b.Severity] {
			return order[a.Severity] < order[b.Severity]
		}
		return a.ID+a.Title < b.ID+b.Title
	})
	return s.report, nil
}

// meet finds the site in the configuration of the server.
func (s *scan) meet() error {
	var notes []string
	s.sites, notes = conf.Load(s.snap)
	for _, n := range notes {
		s.note("%s", n)
	}
	if len(s.sites) == 0 {
		return errors.New("the configuration of " + s.snap.Host + " has no sites\n  " + strings.Join(notes, "\n  "))
	}
	named := false
	s.site, named = conf.Pick(s.sites, s.door.Host, s.door.Port, s.door.TLS)
	if !named && len(s.site.Names) > 0 {
		var names []string
		for _, x := range s.sites {
			names = append(names, x.Name())
		}
		return fmt.Errorf("%s has no site called %s, so this is not tested. Its sites are: %s", s.snap.Host, s.door.Host, strings.Join(names, ", "))
	}
	s.report.Inside = s.snap.Host
	for _, v := range s.snap.Servers {
		if v.Kind == s.site.Kind {
			s.report.Server = strings.TrimSpace(map[string]string{"nginx": "nginx", "apache": "Apache", "iis": "IIS"}[v.Kind] + " " + v.Version)
		}
	}
	return nil
}

type sample struct {
	url  string
	file string
	mark string
}

// samples lists harmless files of the site that should be public.
func (s *scan) samples(site *conf.Site, most int) (found []sample) {
	for _, f := range s.snap.Folders {
		for _, d := range f.Dirs {
			if d.Sample == nil || d.Sample.Mark == "" || d.Sample.Size == 0 {
				continue
			}
			file := join(f.Path, d.Sample.Path)
			for _, u := range site.URLs(file) {
				if len(found) < most {
					found = append(found, sample{escape(u), file, d.Sample.Mark})
				}
			}
		}
	}
	return found
}

// same says if an address really hands out this file.
func same(c *probe.Client, url, mark string) (bool, *probe.Response) {
	r, err := c.Head(url)
	if err != nil {
		return false, nil
	}
	return r.Status == 200 && mark != "" && probe.Mark(r.Body) == mark, r
}

// identify makes sure that the site and the server belong together, by
// comparing a few public files.
func (s *scan) identify() error {
	list := s.samples(s.site, 200)
	matched, tried := 0, 0
	for _, x := range list {
		if strings.HasPrefix(x.url, "/icons/") { // every Apache has the same ones
			continue
		}
		if tried++; tried > 12 {
			break
		}
		if ok, _ := same(s.door, x.url, x.mark); ok {
			matched++
			break
		}
	}
	if matched == 0 && len(s.site.Names) == 0 {
		return fmt.Errorf("could not confirm that %s is the server %s, so this is not tested.\n"+
			"The site has no name in the configuration, and none of its files came back the same", s.door.Host, s.snap.Host)
	}
	if matched == 0 && s.home.Status >= 500 {
		return fmt.Errorf("%s answers with the error %d, so nothing can be tested. Repair the site first", s.door.URL("/"), s.home.Status)
	}
	public := false
	known := false
	for _, a := range s.snap.Addresses {
		public = public || isPublic(a)
		known = known || a == s.door.Address
	}
	s.front = public && !known && isPublic(s.door.Address)
	switch {
	case matched > 0:
		s.step(true, "Same server: a file from %s came back the same", s.snap.Host)
	default:
		s.note("No file could confirm that %s is served by %s. If it is another server, the causes below are wrong", s.door.Host, s.snap.Host)
	}
	if s.door.TLS {
		plain := *s.door
		plain.TLS, plain.Port = false, 80
		for _, b := range s.site.Binds {
			if !b.TLS && s.door.Port != 443 {
				plain.Port = b.Port
			}
		}
		if r, err := plain.Get("/"); err == nil && r.Status < 300 {
			s.plain = &plain
		}
	}
	return nil
}

func isPublic(address string) bool {
	ip := net.ParseIP(address)
	return ip != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() &&
		!(ip.To4() != nil && ip.To4()[0] == 100 && ip.To4()[1]&0xc0 == 64)
}

// doors lists the ways in to test.
func (s *scan) doors() []*probe.Client {
	if s.plain != nil {
		return []*probe.Client{s.door, s.plain}
	}
	return []*probe.Client{s.door}
}
