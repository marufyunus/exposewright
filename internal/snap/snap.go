// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package snap describes what the collectors found on a server.
package snap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// RiskyPattern selects files that visitors should never get. Both collectors
// use it, so it keeps to what Python, .NET and Go all understand.
const RiskyPattern = `(` +
	`\.(bak|backup|old|orig|save|swp|swo|tmp|copy|dist|sql|sqlite3?|mdb|dump|dmp|pfx|p12|key|pem|jks|kdbx|ovpn|ppk|log|inc|cfg|ini|conf|tfstate|tfvars)(\.(gz|bz2|xz|zip|\d+))?$` +
	`|\.(zip|tar|tgz|7z|rar|tar\.(gz|bz2|xz))$` +
	`|~$` +
	`|/\.env[^/]*$|/\.(htpasswd|npmrc|pypirc|netrc|pgpass|git-credentials|DS_Store|bash_history)$` +
	`|/\.git/(config|HEAD)$|/\.svn/(entries|wc\.db)$|/\.hg/hgrc$` +
	`|/(id_rsa|id_dsa|id_ecdsa|id_ed25519|error_log|dockerfile|docker-compose[^/]*\.ya?ml|database\.yml|secrets\.ya?ml|appsettings[^/]*\.json|credentials(\.json)?|composer\.lock)$` +
	`|/(phpinfo|info|test|php_info|pinfo)\.php$` +
	`)`

type Snapshot struct {
	Format        int               `json:"format"`
	Host          string            `json:"host"`
	OS            string            `json:"os"`
	Time          string            `json:"time"`
	Admin         bool              `json:"admin"`
	Servers       []Server          `json:"servers"`
	Folders       []Folder          `json:"folders"`
	FolderConfigs []File            `json:"folderConfigs"`
	Listeners     []Listener        `json:"listeners"`
	Addresses     []string          `json:"addresses"`
	Windows       map[string]string `json:"windows"`
	Notes         []string          `json:"notes"`
}

type Server struct {
	Kind      string            `json:"kind"`
	Version   string            `json:"version"`
	Main      string            `json:"main"`
	Base      string            `json:"base"`
	Running   bool              `json:"running"`
	Files     []File            `json:"files"`
	Variables map[string]string `json:"variables"`
}

type File struct {
	Path string `json:"path"`
	Text string `json:"text"`
}

type Folder struct {
	Path     string  `json:"path"`
	Risky    []Entry `json:"risky"`
	Dirs     []Dir   `json:"dirs"`
	Count    int     `json:"count"`
	Complete bool    `json:"complete"`
}

// Entry is one file. Mark is the start of the SHA-256 of its first 256 bytes,
// enough to recognise the file and too short to give anything away.
type Entry struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	Mark string `json:"mark"`
	Kind string `json:"kind"`
}

type Dir struct {
	Path   string   `json:"path"`
	Index  bool     `json:"index"`
	Names  []string `json:"names"`
	Sample *Entry   `json:"sample"`
}

type Listener struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// Parse reads a snapshot, and says clearly when the text isn't one.
func Parse(raw []byte) (*Snapshot, error) {
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if i := bytes.IndexByte(raw, '{'); i > 0 { // a login banner came first
		raw = raw[i:]
	}
	var s Snapshot
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&s); err != nil {
		return nil, fmt.Errorf("this is not a file from an exposewright script: %w", err)
	}
	if s.Format != 1 {
		return nil, fmt.Errorf("this file has format %d, and this version reads format 1", s.Format)
	}
	if len(s.Servers) == 0 {
		return nil, errors.New("no nginx, Apache or IIS configuration was found on " + s.Host + hint(&s))
	}
	return &s, nil
}

func hint(s *Snapshot) string {
	if len(s.Notes) > 0 {
		return "\n  " + strings.Join(s.Notes, "\n  ")
	}
	return ""
}

// Load reads a snapshot from a file.
func Load(path string) (*Snapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}
