// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package probe sends plain requests to a web server. It writes requests
// itself, because the usual HTTP clients tidy up addresses before sending
// them, and the untidy ones matter here.
package probe

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Agent is how the scanner introduces itself in the logs of the server.
var Agent = "exposewright"

// Limit spaces out requests and counts them.
type Limit struct {
	tick     *time.Ticker
	Requests atomic.Int64
	Refused  atomic.Int64
}

// NewLimit allows a number of requests per second.
func NewLimit(perSecond int) *Limit {
	return &Limit{tick: time.NewTicker(time.Second / time.Duration(max(1, perSecond)))}
}

// Client talks to one address as if it were one site.
type Client struct {
	Address string // what to connect to
	Port    int
	TLS     bool
	Host    string // the site to ask for
	Timeout time.Duration
	Limit   *Limit
}

// Response is an answer with the start of its body.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Mark fingerprints the first 256 bytes like the collectors do.
func Mark(body []byte) string {
	sum := sha256.Sum256(body[:min(256, len(body))])
	return hex.EncodeToString(sum[:])[:8]
}

// URL gives the address of a path as a visitor would type it.
func (c *Client) URL(path string) string {
	scheme, usual := "http", 80
	if c.TLS {
		scheme, usual = "https", 443
	}
	host := c.Host
	if c.Port != usual {
		host = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(c.Port))
	}
	return scheme + "://" + host + path
}

// For returns a client for another site at the same address.
func (c *Client) For(host string) *Client {
	d := *c
	d.Host = host
	return &d
}

func (c *Client) dial(config *tls.Config) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(c.Address, strconv.Itoa(c.Port)), c.Timeout)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(c.Timeout))
	if !c.TLS {
		return conn, nil
	}
	if config == nil {
		config = &tls.Config{MinVersion: tls.VersionTLS10}
	}
	if net.ParseIP(c.Host) == nil {
		config.ServerName = c.Host
	}
	config.InsecureSkipVerify = true // the certificate is checked separately
	t := tls.Client(conn, config)
	if err := t.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}
	return t, nil
}

// Get asks for a path exactly as written.
func (c *Client) Get(path string, headers ...string) (*Response, error) {
	return c.Do("GET", path, 64<<10, headers...)
}

// Head reads only the first bytes, enough to recognise a file.
func (c *Client) Head(path string) (*Response, error) { return c.Do("GET", path, 256) }

// Do sends one request and reads at most limit bytes of the body.
func (c *Client) Do(method, path string, limit int64, headers ...string) (*Response, error) {
	if strings.ContainsAny(path, " \r\n") || strings.ContainsAny(c.Host, " \r\n/") {
		return nil, fmt.Errorf("not a valid address: %q", path)
	}
	if c.Limit != nil {
		<-c.Limit.tick.C
		c.Limit.Requests.Add(1)
	}
	conn, err := c.dial(nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	host := c.Host
	if c.Port != 80 && !c.TLS || c.Port != 443 && c.TLS {
		host = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(c.Port))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n", method, path, host, Agent)
	for i := 0; i+1 < len(headers); i += 2 {
		fmt.Fprintf(&b, "%s: %s\r\n", headers[i], headers[i+1])
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, err
	}
	answer, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		return nil, err
	}
	defer answer.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(answer.Body, limit))
	if c.Limit != nil && answer.StatusCode == http.StatusTooManyRequests {
		c.Limit.Refused.Add(1)
	}
	return &Response{answer.StatusCode, answer.Header, body}, nil
}

// Handshake tries one TLS version, or any if version is 0.
func (c *Client) Handshake(version uint16) (*tls.ConnectionState, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS10}
	if version != 0 {
		config.MinVersion, config.MaxVersion = version, version
		for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			config.CipherSuites = append(config.CipherSuites, s.ID)
		}
	}
	conn, err := c.dial(config)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	return &state, nil
}
