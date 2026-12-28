# Contributing

Bug reports, ideas and pull requests are welcome.

```console
git clone https://github.com/marufyunus/exposewright
cd exposewright
go vet ./...
go test ./...
```

The tests with real web servers change the configuration of the machine, so they only run when
you ask for them. Use a virtual machine that you can throw away:

```console
sudo env PATH="$PATH" EXPOSEWRIGHT_TEST=nginx,apache go test -v .
```

A few ground rules:

- Every finding needs a planted mistake that it catches, a clean site where it stays quiet, and a fix that works.
- A wrong answer is worse than none. If something can't be proven from outside, say so in the finding.
- The scripts in `internal/collect` only read. They must stay plain enough to be checked by eye, and
  give the same result in PowerShell and Python.
- Secrets never leave the server. Add new ones to both scripts and to the test.
- The scan sends no data, logs in nowhere and carries no exploits.
- Only the standard library.
- Never commit files from a real server. Use names like `example.com` and `shop.test`.
- Submit only work you have the right to license under Apache 2.0.
