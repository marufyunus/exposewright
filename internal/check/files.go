// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

package check

import (
	"path"
	"regexp"
	"strings"

	"github.com/marufyunus/exposewright/internal/snap"
)

// kind says what a leftover file is and how bad it is to lose it.
type kind struct {
	severity, what, detail string
	info                   bool // a PHP page that shows the settings, seen by its content
}

var kinds = []struct {
	pattern string
	kind    kind
}{
	{`(^|/)\.env[^/]*(example|sample|template|dist)$`, kind{}},
	{`(^|/)(phpinfo|info|test|php_info|pinfo)\.php$`, kind{"medium", "the PHP settings", "They show versions, paths and often passwords from the environment", true}},
	{`(^|/)\.(git|svn|hg)/`, kind{"high", "the source code and its history", "With these files the whole project can be rebuilt, with all passwords that were ever saved in it", false}},
	{`(^|/)\.env[^/]*$|(^|/)(appsettings[^/]*\.json|database\.yml|secrets\.ya?ml|credentials(\.json)?)$|\.(tfstate|tfvars)(\.|$)`, kind{"high", "the settings of an application", "Files like this usually hold passwords and keys", false}},
	{`(^|/)(id_(rsa|dsa|ecdsa|ed25519))$|\.(pfx|p12|jks|kdbx|ppk|ovpn)$`, kind{"high", "a private key", "", false}},
	{`(^|/)\.(htpasswd|npmrc|pypirc|netrc|pgpass|git-credentials)$`, kind{"high", "a password file", "", false}},
	{`\.(sql|sqlite3?|mdb|dump|dmp)(\.(gz|bz2|xz|zip|\d+))?$`, kind{"high", "a database backup", "", false}},
	{`(^|/)(web|wp-config|config|settings|configuration|local|parameters)[^/]*\.(bak|backup|old|orig|save|swp|swo|copy|tmp)$|(config|settings)[^/]*~$`, kind{"high", "an old copy of the settings", "It usually holds the same passwords as the current one", false}},
	{`(back-?up|bak|old|dump|database|\bdb\b|www|htdocs|wwwroot|site|private|\d{4}-?\d{2})[^/]*\.(zip|tar|tgz|7z|rar|gz|bz2|xz)$`, kind{"high", "a backup archive", "", false}},
	{`\.(zip|tar|tgz|7z|rar|gz|bz2|xz)$`, kind{"low", "an archive", "Is it meant for the public?", false}},
	{`\.log(\.\d+)?$|(^|/)error_log$`, kind{"medium", "a log file", "Logs give away addresses, paths and sometimes sessions", false}},
	{`(^|/)\.bash_history$`, kind{"high", "the command history of a user", "", false}},
	{`\.(bak|backup|old|orig|save|swp|swo|copy|tmp)(\.\w+)?$|~$`, kind{"medium", "an old copy of a file", "Copies of code are sent as text instead of being run", false}},
	{`\.(inc|cfg|ini|conf)$|(^|/)docker-compose[^/]*$`, kind{"medium", "a configuration file", "", false}},
	{`\.key$`, kind{"medium", "what may be a key", "", false}},
	{`(^|/)(dockerfile|composer\.lock|\.ds_store)$|\.dist$`, kind{"low", "a file that only developers need", "It tells which software and files are here", false}},
}

func classify(e snap.Entry) (kind, bool) {
	if e.Kind == "private key" {
		return kind{"high", "a private key", "", false}, true
	}
	for _, k := range kinds {
		if regexp.MustCompile(`(?i)` + k.pattern).MatchString(e.Path) {
			return k.kind, k.kind.severity != ""
		}
	}
	return kind{}, false // such as a certificate, which is public anyway
}

// escape writes a file path as part of an address.
func escape(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c > ' ' && c < 0x7f && !strings.ContainsRune(`"#%<>?[\]^{|}`+"`", rune(c)) {
			b.WriteByte(c)
			continue
		}
		const hex = "0123456789ABCDEF"
		b.WriteString("%" + string(hex[c>>4]) + string(hex[c&15]))
	}
	return b.String()
}

func join(folder, file string) string {
	return path.Join(strings.ReplaceAll(folder, `\`, "/"), file)
}
