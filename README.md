<h1 align="center">exposewright</h1>

<p align="center"><b>See what strangers can really get from your web server, and which setting to change.</b></p>

<p align="center">
  <a href="https://github.com/marufyunus/exposewright/actions/workflows/ci.yml"><img src="https://github.com/marufyunus/exposewright/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/marufyunus/exposewright/releases/latest"><img src="https://img.shields.io/github/v/release/marufyunus/exposewright" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue" alt="License"></a>
</p>

A scanner on the outside has to guess. It doesn't know about the backup in `/old`, the login rule that one line further down switches off, or the test site that nobody remembers. A configuration checker on the inside can't tell what a visitor really gets.

**exposewright does both.** It reads the configuration and the file names on your server, tries from outside what a stranger could try, and compares the two. Every problem comes with a proof, the file and line that causes it, and the lines to change. It works with **nginx**, **Apache** and **IIS**.

![exposewright finds a database backup and an open login area, and names the line behind each](docs/nginx.svg)

## What it finds

| | |
|---|---|
| **Private files** | Backups, database dumps, `.env`, `.git`, private keys, logs and old copies that can be downloaded |
| **Broken rules** | Areas with a login or a block that still open: through another address, another site, plain http, or a form of the address that the rule misses |
| **Ways around** | Servers that answer past their CDN or firewall, and programs that can be reached without the web server in front |
| **Forgotten sites** | Test and old sites that still answer |
| **Lost settings** | Security headers that are set but never arrive |
| **Talkative pages** | Folder listings, status pages, PHP and ASP.NET details |
| **Encryption** | Old TLS versions, certificate problems, and http that doesn't lead to https |

It also knows the traps of each server, such as `.htaccess` files that nginx ignores, nginx aliases that let visitors step out of a folder, or ASP.NET logins that don't cover plain files on IIS.

## Install

Download one file from the [latest release](https://github.com/marufyunus/exposewright/releases/latest). There is nothing else to install.

```sh
# Linux
curl -fLo exposewright https://github.com/marufyunus/exposewright/releases/latest/download/exposewright-linux-amd64
chmod +x exposewright
```

```powershell
# Windows
Invoke-WebRequest https://github.com/marufyunus/exposewright/releases/latest/download/exposewright-windows-amd64.exe -OutFile exposewright.exe
```

From the folder you saved it in, the command is `./exposewright` on Linux and macOS, and `.\exposewright.exe` on Windows.

With Go: `go install github.com/marufyunus/exposewright@latest`

## Use

Run it without anything, and it asks what it needs to know:

```sh
exposewright
```

Or say it in one line: the website, and the way to its server.

| Your server | |
|---|---|
| has SSH, on Linux or Windows | `exposewright example.com admin@web1` |
| has PowerShell remoting (WinRM), and you are on Windows | `exposewright example.com --winrm web1` |
| is the machine you are on | `exposewright example.com --local` |
| has none of these | use a script, see below |
| is out of reach | `exposewright example.com` looks at encryption, headers and methods only |

Add `--short` for the list of problems without the details.

### A server without SSH or WinRM

One small script reads the server. It needs only PowerShell or Python, and it is plain text that you can read first.

1. Get the script: `exposewright script powershell`, or `exposewright script python`. Both are in the release too.
2. Copy it to the server and run it there, as administrator or root:

   ```powershell
   powershell -ExecutionPolicy Bypass -File collect.ps1
   ```

   ```sh
   sudo python3 collect.py
   ```

3. Copy the file it writes back to your machine, and scan from there:

   ```sh
   exposewright example.com exposewright-WEB1.json
   ```

![exposewright finds that an ASP.NET login on IIS does not cover plain files](docs/iis.svg)

## In a pipeline

```sh
exposewright example.com admin@web1 --json > today.json
exposewright example.com admin@web1 --baseline last.json --fail-on-new
```

The exit code is 0 when nothing was found, 1 for problems and 2 when the scan didn't work. `--fail-on high` looks at serious ones only.

## Careful by design

- **It changes nothing.** The scripts only read, and the scan never sends data, logs in or tries passwords.
- **It keeps secrets out.** Passwords, keys and comments are removed on the server, before anything is written or sent. What is in your web files never leaves it, only names, sizes and a short fingerprint.
- **It checks that the site is yours.** With access to a server, it only tests names that are in the configuration of that server.
- **It is polite.** 20 requests per second at most, unless you say otherwise.

Before you change a setting, keep a copy of the file, and check it with `nginx -t` or `apachectl configtest`.

The file from the server still shows how your sites are built, so treat it like a configuration file. Only scan servers that are yours or that you may test.

## More

- [All options and all findings](docs/reference.md)
- [How it works, and what it can't see](docs/how-it-works.md)
- [Contributing](CONTRIBUTING.md) and [security](SECURITY.md)

## License

Apache 2.0. Copyright 2026 Maruf Yunus.
