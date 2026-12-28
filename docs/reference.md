# Reference

## Scan

```
exposewright <website> [the way to its server] [options]
```

Without `http://` or `https://` in front of the website, it tries https first and then http.

| The way to the server | |
|---|---|
| `admin@web1` | Read it over SSH, on Linux or Windows. Uses your own `ssh` program with its keys and settings, and `sudo` on the server if that works without a password |
| `file.json` | Use the file that a script made on the server |
| `--winrm web1` | Read it over PowerShell remoting. Works from a Windows machine |
| `--local` | Read the machine you are on |
| nothing | Look from outside only |

In scripts of your own you can write `--via admin@web1` and `--snapshot file.json` as well.

| Option | |
|---|---|
| `--short` | Only the list of problems, without the details |
| `--port N` | SSH port |
| `--user name` | Ask for the password of this user, with `--winrm` |
| `--address IP` | Connect here instead of looking up the name. Useful before a site goes live |
| `--origin IP` | Public address of the server behind a proxy or CDN, to see if it answers directly |
| `--rate N` | Most requests per second, 20 by default |
| `--timeout 10s` | How long to wait for each answer |
| `--ignore ID` | Leave out a finding by its ID or its address. Can be repeated |
| `--json` | Print the result as JSON |
| `--fail-on LEVEL` | Exit with 1 only from this level: `low`, `medium` or `high` |
| `--baseline old.json` | Mark what is new since an earlier `--json` result |
| `--fail-on-new` | Exit with 1 only for new findings |

Set `NO_COLOR` to print without colours, or `FORCE_COLOR` to keep them in a file.

## Scripts

`exposewright script powershell` and `exposewright script python` save the script that reads a server as `collect.ps1` or `collect.py`, and say how to use it. Add `--print` to print it instead. Both scripts write `exposewright-<host>.json` in the current folder.

| PowerShell | Python | |
|---|---|---|
| `-Out file` | `--out file` | Write to another file, or to the screen with `-` |
| `-Config file` | `--config file` | Also read an nginx or Apache configuration in an unusual place |

Run them as administrator or root. Without that, IIS can't be read at all, and other servers only in part.

## Findings

| ID | Level | What it means |
|---|---|---|
| `exposed-file` | high to low | A private file can be downloaded. The proof compares it with the file on the server |
| `open-rule` | high, medium | An area that should be closed opens. High when a file proves it |
| `alias-trap` | high | An nginx alias lets visitors step out of its folder |
| `origin-open` | high | The server answers past the proxy or CDN in front of it |
| `backend-open` | high | The program behind the web server can be reached directly |
| `trace` | high | ASP.NET shows the requests of other visitors |
| `certificate` | high, medium | The certificate has run out, soon will, has the wrong name or isn't trusted |
| `forgotten-site` | medium | A site without a public name, or with a name like `test`, answers to anyone |
| `folder-listing` | medium | A folder shows its files |
| `lost-header` | medium | A security header is set, but some pages come without it |
| `old-tls` | medium | TLS 1.0 or 1.1 still works |
| `http-stays` | medium | The site also works over http, next to https |
| `no-https` | medium | The address given has no encryption |
| `webdav` | medium | WebDAV is on |
| `fixed-machine-key` | medium | A machine key is written out in an ASP.NET configuration |
| `detailed-errors` | medium | IIS or ASP.NET shows error details to strangers |
| `status-page` | medium, low | The status or info page of Apache or nginx is open |
| `missing-headers` | low | Security headers are not set at all |
| `trace-method` | low | The server repeats requests back |
| `debug` | low | An ASP.NET application runs in debug mode |
| `short-names` | low | Windows makes short names for files, which makes guessing easier |

## JSON

```json
{
  "target": "https://example.com",
  "address": "203.0.113.10",
  "server": "nginx 1.28.0",
  "inside": "web1",
  "time": "2026-12-27T20:00:00Z",
  "requests": 118,
  "steps": [
    {
      "ok": false,
      "text": "Private files: 1 of 4 can be downloaded"
    }
  ],
  "findings": [
    {
      "id": "exposed-file",
      "severity": "high",
      "title": "Anyone can download a database backup",
      "urls": [
        "https://example.com/old/db.sql"
      ],
      "proof": "GET /old/db.sql returned 200 and the same file as on the server, 41 MB",
      "cause": "No location handles this address, so the site just serves the file",
      "where": "/etc/nginx/sites-enabled/shop line 7",
      "fix": "location ~* \\.(bak|sql)$ {\n    deny all;\n}"
    }
  ]
}
```

A finding without `proof` was read in the configuration and doesn't show from outside.
