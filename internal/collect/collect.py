#!/usr/bin/env python3
# Copyright 2026 Maruf Yunus
# SPDX-License-Identifier: Apache-2.0
"""exposewright collector for servers with Python 3.6 or later.

It reads the configuration of nginx, Apache and IIS and the names of the files
in their web folders, and writes one JSON file. It changes nothing, opens no
network connection and needs nothing but Python. Passwords, keys and comments
are taken out before anything is written.

    sudo python3 collect.py                 writes exposewright-<host>.json
    sudo python3 collect.py --out -         prints it instead
    sudo python3 collect.py --config FILE   also reads this nginx or Apache file
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import re
import socket
import subprocess
import sys

RISKY = re.compile(r"""@RISKY@""", re.I)
STATIC = re.compile(r"\.(css|js|png|jpg|jpeg|gif|svg|ico|txt|html?|woff2?|webp|xml|json|pdf)$", re.I)
INDEX = re.compile(r"^(index|default|iisstart|home)\.\w+$", re.I)
SKIP = {"node_modules", "objects", "__pycache__"}
MAX_FILES, MAX_RISKY, MAX_DIRS, MAX_TEXT = 300000, 5000, 3000, 2000000
WINDOWS = os.name == "nt"

notes = []


def note(text):
    if text not in notes:
        notes.append(text)


# ---- taking secrets out -------------------------------------------------

SECRET_NAME = r"[\w.-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential)[\w.-]*"


def clean_xml(text):
    blank = lambda m: "<!--" + "\n" * m.group(0).count("\n") + "-->"
    text = re.sub(r"<!--.*?-->", blank, text, flags=re.S)

    def key(m):
        return m.group(0) if m.group(3).lower().startswith("autogenerate") else m.group(1) + m.group(2) + "***" + m.group(2)
    text = re.sub(r"""(\b(?:validationKey|decryptionKey)\s*=\s*)(["'])(.*?)\2""", key, text, flags=re.I | re.S)
    text = re.sub(r"""(\b(?:connectionString|sessionKey|cookieValue|%s)\s*=\s*)(["']).*?\2""" % SECRET_NAME,
                  r"\1\2***\2", text, flags=re.I | re.S)

    def add(m):
        return re.sub(r"""(\bvalue\s*=\s*)(["']).*?\2""", r"\1\2***\2", m.group(0), flags=re.I | re.S)
    for section in ("appSettings", "environmentVariables", "connectionStrings"):
        text = re.sub(r"<%s\b.*?</%s\s*>" % (section, section), add, text, flags=re.I | re.S)
    return re.sub(r"://[^/\s:@\"']+:[^/\s@\"']+@", "://***@", text)


def clean_lines(text):
    out, secret_map = [], False
    for line in text.split("\n"):
        if line.lstrip().startswith("#"):
            out.append("#")
            continue
        if secret_map:  # the values that a map compares a key or token with
            secret_map = "}" not in line
            out.append("}" if "}" in line else "")
            continue
        line = re.sub(r"(?i)^(\s*map\s+[\"']?\$%s[\"']?\s+\S+\s*\{).*\}" % SECRET_NAME, r"\1}", line)
        secret_map = bool(re.match(r"(?i)\s*map\s+[\"']?\$%s[\"']?\s+\S+\s*\{\s*$" % SECRET_NAME, line))
        line = re.sub(r"(?i)(\$%s[\"']?\s*!?[=~]\*?\s*)(\"[^\"]*\"|'[^']*'|[^)\s]+)" % SECRET_NAME, r'\1"***"', line)
        line = re.sub(r"://[^/\s:@\"']+:[^/\s@\"']+@", "://***@", line)
        line = re.sub(r"(?i)(\bauthorization\b[\"']?\s+)(\"[^\"]*\"|'[^']*'|[^;\s]+(?:\s+[^;\s]+)?)", r'\1"***"', line)
        line = re.sub(r"(?i)^(\s*AuthLDAPBindPassword\s+).*", r"\1***", line)
        line = re.sub(r"(?i)^(\s*(?:DBDParams|SSLPassPhraseDialog|secure_link_md5|SessionCryptoPassphrase)\s+)[^;]*", r"\1***", line)
        line = re.sub(r"(?i)((?:^|\s)\$?(?!proxy_pass|fastcgi_pass|uwsgi_pass|scgi_pass|grpc_pass|ssl_)%s[\"']?\s+)(\"[^\"]*\"|'[^']*'|[^;\s]+)" % SECRET_NAME,
                      r'\1"***"', line)
        out.append(line)
    return "\n".join(out)


def read(path, xml=False):
    try:
        if os.path.getsize(path) > MAX_TEXT:
            note("Too large to read: " + path)
            return None
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        note("Cannot read %s (%s)" % (path, e.strerror or e))
        return None
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16", "replace")
    else:
        text = raw.decode("utf-8-sig", "replace")
    text = text.replace("\r\n", "\n")
    return clean_xml(text) if xml else clean_lines(text)


# ---- finding the servers ------------------------------------------------

def run(*command):
    try:
        done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
        return done.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""


def processes():
    """Returns the lower-case program name, path and arguments of each process."""
    found = []
    if WINDOWS:
        for line in run("tasklist", "/fo", "csv", "/nh").splitlines():
            found.append((line.split('","')[0].strip('"').lower().replace(".exe", ""), "", []))
        return found
    for pid in glob.glob("/proc/[0-9]*"):
        try:
            with open(pid + "/comm") as f:
                name = f.read().strip().lower()
            with open(pid + "/cmdline", "rb") as f:
                words = f.read().decode("utf-8", "replace").replace("\0", " ").split()
            try:
                path = os.readlink(pid + "/exe")
            except OSError:
                path = ""
            found.append((name, path, words))
        except OSError:
            continue
    return found


def follow(start, pattern, base, variables=None):
    """Reads a configuration file and all files that it includes."""
    files, queue = {}, [start]
    while queue and len(files) < 2000:
        path = queue.pop(0)
        if path in files or os.path.isdir(path):
            continue
        text = read(path)
        if text is None:
            continue
        files[path] = text
        if variables is not None:
            for name, value in re.findall(r"(?im)^\s*Define\s+(\w+)\s+\"?([^\"\n]+)", text):
                variables[name] = value.strip()
            root = re.search(r"(?im)^\s*ServerRoot\s+\"?([^\"\n]+)", text)
            if root:
                base = expand(root.group(1).strip(), variables)
        for target in re.findall(pattern, text):
            target = expand(target.strip().strip("\"'"), variables or {})
            if not os.path.isabs(target):
                target = os.path.join(base, target)
            if os.path.isdir(target):
                target = os.path.join(target, "*")
            queue += sorted(glob.glob(target))
    return files, base


def expand(text, variables):
    return re.sub(r"\$\{(\w+)\}", lambda m: variables.get(m.group(1), m.group(0)), text)


def find_nginx(procs, extra):
    running = [p for p in procs if p[0] == "nginx"]
    starts, version = [], ""
    for _, path, words in running:
        if "-c" in words and words.index("-c") + 1 < len(words):
            starts.append(words[words.index("-c") + 1])
    binary = next((p[1] for p in running if p[1]), "nginx")
    about = run(binary, "-V") if not WINDOWS else ""
    match = re.search(r"nginx version: \S+?/([\d.]+)", about)
    if match:
        version = match.group(1)
    match = re.search(r"--conf-path=(\S+)", about)
    if match:
        starts.append(match.group(1))
    starts += ["/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/etc/nginx/nginx.conf",
               "/opt/homebrew/etc/nginx/nginx.conf"]
    if WINDOWS:
        starts += glob.glob(r"C:\nginx*\conf\nginx.conf") + glob.glob(r"C:\Program Files\nginx*\conf\nginx.conf")
    starts = [s for s in extra if "nginx" in s.lower()] + starts
    for start in starts:
        if os.path.isfile(start):
            files, base = follow(start, r"(?m)^\s*include\s+([^;]+);", os.path.dirname(start))
            prefix = re.search(r"--prefix=(\S+)", about)
            return server("nginx", version, start, prefix.group(1) if prefix else os.path.dirname(base), files, bool(running))
    return None


def find_apache(procs, extra):
    running = [p for p in procs if p[0] in ("apache2", "httpd", "httpd.worker")]
    starts = [s for s in extra if "nginx" not in s.lower()]
    for _, path, words in running:
        if "-f" in words and words.index("-f") + 1 < len(words):
            starts.append(words[words.index("-f") + 1])
    starts += ["/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/usr/local/apache2/conf/httpd.conf",
               "/etc/apache2/httpd.conf", "/usr/local/etc/apache24/httpd.conf"]
    if WINDOWS:
        starts += [r"C:\xampp\apache\conf\httpd.conf", r"C:\Apache24\conf\httpd.conf"]
    for start in starts:
        if not os.path.isfile(start):
            continue
        folder = os.path.dirname(start)
        base = os.path.dirname(folder) if os.path.basename(folder) == "conf" else folder
        variables = {}
        envvars = os.path.join(folder, "envvars")
        if os.path.isfile(envvars):
            for name, value in re.findall(r"(?m)^\s*export\s+(APACHE_\w+)=([^\n]*)", read(envvars) or ""):
                variables[name] = value.replace("$SUFFIX", "").strip("\"' ")
        files, base = follow(start, r"(?im)^\s*Include(?:Optional)?\s+([^\n]+)", base, variables)
        binary = next((p[1] for p in running if p[1]), "apache2" if "apache2" in start else "httpd")
        match = re.search(r"Apache/([\d.]+)", run(binary, "-v")) if not WINDOWS else None
        found = server("apache", match.group(1) if match else "", start, base, files, bool(running))
        found["variables"] = variables
        return found
    return None


def find_iis(procs):
    if not WINDOWS:
        return None
    windir = os.environ.get("windir", r"C:\Windows")
    start = os.path.join(windir, "System32", "inetsrv", "config", "applicationHost.config")
    if not os.path.isfile(start) and sys.maxsize < 2 ** 32:
        start = os.path.join(windir, "Sysnative", "inetsrv", "config", "applicationHost.config")
    if not os.path.exists(os.path.dirname(start)):
        return None
    text = read(start, xml=True)
    if text is None:
        note("The IIS configuration can only be read as administrator")
        return None
    return server("iis", registry_text(r"SOFTWARE\Microsoft\InetStp", "VersionString").replace("Version ", ""),
                  start, "", {start: text}, any(p[0] == "w3wp" or p[0] == "inetinfo" or p[0] == "svchost" for p in procs))


def server(kind, version, start, base, files, running):
    return {"kind": kind, "version": version, "main": start, "base": base, "running": running,
            "files": [{"path": p, "text": t} for p, t in files.items()]}


def registry_text(key, name, default=""):
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
            return str(winreg.QueryValueEx(handle, name)[0])
    except (ImportError, OSError):
        return default


def windows_settings():
    settings = {}
    base = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
    for protocol in ("SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"):
        for name in ("Enabled", "DisabledByDefault"):
            settings["%s %s" % (protocol, name)] = registry_text(base + "\\" + protocol + r"\Server", name)
    settings["8.3 names"] = registry_text(r"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsDisable8dot3NameCreation")
    settings["windows"] = registry_text(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName")
    return settings


# ---- web folders ---------------------------------------------------------

def web_folders(servers):
    folders = []
    for item in servers:
        variables = dict(item.get("variables") or {})
        for text in (f["text"] for f in item["files"]):
            if item["kind"] == "nginx":
                found = re.findall(r"(?m)(?:^|[{;])\s*(?:root|alias)\s+\"?([^;\"]+)\"?\s*;", text)
            elif item["kind"] == "apache":
                found = re.findall(r"(?im)^\s*DocumentRoot\s+\"?([^\"\n]+)", text)
                found += re.findall(r"(?im)^\s*Alias\s+\S+\s+\"?([^\"\n]+)", text)
            else:
                found = re.findall(r"""(?i)\bphysicalPath\s*=\s*["']([^"']+)""", text)
            for path in found:
                path = os.path.expandvars(expand(path.strip(), variables))
                if "$" in path:
                    note("A web folder is chosen by a variable and was not listed: " + path)
                    continue
                if not os.path.isabs(path):
                    path = os.path.join(item["base"], path)
                path = os.path.normpath(path)
                if os.path.dirname(path) == path:
                    note("The whole disk is a web folder, and was not listed: " + path)
                elif os.path.isdir(path):
                    folders.append(path)
    folders = sorted(set(folders))
    return [f for f in folders if not any(f != g and f.startswith(g + os.sep) for g in folders)]


def describe(path, name, root):
    """Gives the size and a short fingerprint of the first 256 bytes, never the content."""
    entry = {"path": os.path.relpath(os.path.join(path, name), root).replace(os.sep, "/")}
    try:
        entry["size"] = os.path.getsize(os.path.join(path, name))
        with open(os.path.join(path, name), "rb") as f:
            head = f.read(256)
        entry["mark"] = hashlib.sha256(head).hexdigest()[:8]
        if b"PRIVATE KEY" in head:
            entry["kind"] = "private key"
    except OSError:
        entry["mark"] = ""
    return entry


def list_folder(root, configs):
    result = {"path": root, "risky": [], "dirs": [], "count": 0, "complete": True}
    for path, dirs, names in os.walk(root, onerror=lambda e: note("Cannot list " + str(e.filename))):
        inside = os.path.relpath(path, root).replace(os.sep, "/")
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        names.sort()
        result["count"] += len(names)
        sample = None
        for name in names:
            relative = name if inside == "." else inside + "/" + name
            if name.lower() in ("web.config", ".htaccess") and len(configs) < 1000:
                text = read(os.path.join(path, name), xml=name.lower() == "web.config")
                if text is not None:
                    configs.append({"path": os.path.join(path, name), "text": text})
            if RISKY.search("/" + relative):
                if len(result["risky"]) < MAX_RISKY:
                    result["risky"].append(describe(path, name, root))
            elif sample is None and STATIC.search(name) and not INDEX.match(name):
                sample = describe(path, name, root)
        if len(result["dirs"]) < MAX_DIRS and "/.git" not in "/" + inside:
            entry = {"path": "" if inside == "." else inside, "index": any(INDEX.match(n) for n in names),
                     "names": (names + dirs)[:8]}
            if sample:
                entry["sample"] = sample
            result["dirs"].append(entry)
        if result["count"] > MAX_FILES:
            result["complete"] = False
            note("Only the first %d files were listed in %s" % (MAX_FILES, root))
            break
    return result


# ---- network ---------------------------------------------------------------

def listeners():
    found = set()
    if WINDOWS:
        for line in run("netstat", "-ano", "-p", "TCP").splitlines() + run("netstat", "-ano", "-p", "TCPv6").splitlines():
            words = line.split()
            if len(words) >= 4 and words[0].startswith("TCP") and words[2] in ("0.0.0.0:0", "[::]:0"):
                address, _, port = words[1].rpartition(":")
                found.add((address.strip("[]"), int(port)))
    for path, family in (("/proc/net/tcp", socket.AF_INET), ("/proc/net/tcp6", socket.AF_INET6)):
        try:
            with open(path) as f:
                lines = f.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            words = line.split()
            if words[3] != "0A":
                continue
            address, port = words[1].split(":")
            raw = bytes.fromhex(address)
            if sys.byteorder == "little":
                raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
            found.add((socket.inet_ntop(family, raw), int(port, 16)))
    return [{"address": a, "port": p} for a, p in sorted(found)]


def addresses():
    text = run("ipconfig") if WINDOWS else (run("ip", "-o", "addr") or run("ifconfig"))
    found = re.findall(r"(?:inet6? (?:addr:)?|IPv[46] Address[ .]*: )([0-9a-fA-F.:]+)", text)
    return sorted(set(a for a in found if not a.startswith("127.") and a != "::1" and not a.lower().startswith("fe80")))


def main():
    parser = argparse.ArgumentParser(description="Collects web server settings for exposewright. Changes nothing.")
    parser.add_argument("--out", help="file to write, or - for the screen")
    parser.add_argument("--config", action="append", default=[], help="another nginx or Apache configuration file")
    options = parser.parse_args()
    procs = processes()
    servers = [s for s in (find_nginx(procs, options.config), find_apache(procs, options.config), find_iis(procs)) if s]
    configs = []
    folders = [list_folder(f, configs) for f in web_folders(servers)]
    host = socket.gethostname()
    snapshot = {
        "format": 1, "host": host, "os": "windows" if WINDOWS else sys.platform,
        "time": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "admin": True if WINDOWS else os.geteuid() == 0,
        "servers": servers, "folders": folders, "folderConfigs": configs,
        "listeners": listeners(), "addresses": addresses(),
        "windows": windows_settings() if WINDOWS else {}, "notes": notes,
    }
    text = json.dumps(snapshot)
    if options.out == "-":
        print(text)
        return
    name = options.out or "exposewright-%s.json" % re.sub(r"[^\w.-]", "_", host)
    with os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(text)
    print("Wrote %s: %d web server(s), %d web folder(s). Passwords and keys were left out." % (name, len(servers), len(folders)))
    for item in notes:
        print("  Note: " + item)


main()
