# How it works

## 1. Inside: what the server is set up to do

A script of a few hundred lines runs on the server, over SSH, over PowerShell remoting or by hand. There is one for PowerShell 5.1 and later, and one for Python 3.6 and later. Both give the same result:

- the configuration of nginx, Apache and IIS with all included files, `web.config` and `.htaccess`
- the names of files in the web folders that look private, with their size and a fingerprint
- one ordinary file per folder, to recognise the site by
- the ports on which programs listen, and the addresses of the server
- on Windows, the TLS settings in the registry

A fingerprint is the first 8 characters of the SHA-256 of the first 256 bytes. That is enough to recognise a file and too little to learn anything from it.

The script never runs `nginx -t` or `appcmd`, writes nothing except its result, and opens no connection.

## 2. Outside: what a stranger gets

exposewright turns the configuration into a list of things worth trying. For each private file it works out every address that could lead there. For each closed area it tries the address as it is and then written in other ways, such as with a double slash, an encoded letter or a header that names another address.

A status of 200 alone proves nothing, because many sites answer 200 to everything. A file only counts as exposed if its fingerprint matches the one from the server. If an area has no plain file to compare, the answer must differ from the start page and from what a made-up address gives, and the finding says that it needs a look.

Only the first 256 bytes of a private file are read.

## 3. Together: the cause

For each problem it follows the rules of that web server to the line that decides:

- **nginx**: exact, prefix and pattern locations in the order nginx uses, and which `add_header` lines a location drops
- **Apache**: virtual hosts, `Directory` and `Location` sections, and whether `AllowOverride` lets an `.htaccess` file count
- **IIS**: `applicationHost.config`, `location` elements and each `web.config` on the way down, with their `add`, `remove` and `clear`

## What it can't see

- **Flaws in your application.** It doesn't look for SQL injection, cross-site scripting or weak passwords, and doesn't look up known vulnerabilities by version.
- **Rules inside the application.** It tests the logins and blocks of the web server, not those in your code.
- **Other web servers**, and sites in containers, unless the script runs where their configuration is.
- **Folders chosen by a variable**, such as `root /sites/$host`. The report says so.
- **Every condition.** `if` blocks in nginx, `<If>` in Apache and rewrite rules are not followed, so the cause can be off when they decide. The proof still holds.
- **Address rules that let you in.** If your own address is on the list, the scan can't tell what others get. The report says so.
- **More than one server behind a name.** It compares with the server you name.

Run it from a machine outside your network for the view that counts.
