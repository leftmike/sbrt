# sbrt

`sbrt` runs a command, typically an agent, in a sandbox where nothing is allowed unless you allow it:

- **Filesystem:** no host path is visible unless granted `read` or `write`. `deny` hides paths inside a grant.
- **Network:** no direct network access. Connections go through a proxy run by `sbrt`, which only lets through hosts on your allow list.
- **Environment:** only the environment variables you list are passed in.

On Linux it uses [bubblewrap](https://github.com/containers/bubblewrap), plus a seccomp filter. macOS and Windows aren't supported yet.

## Install

Requires Linux, Go, and bubblewrap 0.8 or newer (`apt install bubblewrap` or `dnf install bubblewrap`).

```
go install github.com/leftmike/sbrt@latest
```

## Quick start

```
sbrt init                       # write ~/.sbrt/sbrt.hcl
sbrt -- make test               # run a command in the sandbox
sbrt --dry-run -- make test     # show what would be granted, and the bwrap command
```

The config `sbrt init` writes grants read access to system paths and your home directory, write access to the current directory, and hides common secret locations such as `~/.ssh` and `~/.aws`. It allows no network access. Edit it to suit.

## Configuration

One config file is used per run: `--config FILE` if given, otherwise `~/.sbrt/sbrt.hcl`. Files are never merged, and nothing is read from the current directory.

```hcl
version = 1

read  = ["/usr", "/bin", "/lib", "/lib64", "/etc/ssl", "~"]
write = [".", "~/.cache/go-build"]
deny  = ["~/.ssh", "~/.aws", ".env"]

env = ["PATH", "TERM", "LANG", "LC_*", "ANTHROPIC_API_KEY", "CI=1"]

network {
  allow       = ["api.anthropic.com:443", "*.github.com", "proxy.golang.org:443"]
  deny        = ["gist.github.com"]
  passthrough = ["*.pinned.example.com"]
}
```

- **Paths:** `~` is your home directory, and relative paths are relative to the current directory. The most specific path wins, so `read = [".git/hooks"]` makes hooks read-only inside a writable project. If a path is listed more than once, the most restrictive entry wins.
- **Env:** `NAME` passes the host value through, `PREFIX*` passes through every matching variable, and `NAME=VALUE` sets a value.
- **Network:** patterns are `HOST[:PORT]`, and no port means any port. In a hostname, `*` matches within one label, and a leading `*.` matches any subdomain. `deny` always wins over `allow`. IPs and CIDRs work too. Private and loopback addresses need an explicit IP or CIDR `allow` entry. `passthrough` uses the same patterns and only matters with `--log-net` (see below).

Flags add to the config for a single run:

```
-r, --read PATH          grant read access
-w, --write PATH         grant read and write access
-d, --deny PATH          hide a path inside a grant
-e, --env NAME[=VALUE]   pass through or set an environment variable
-a, --allow-net PATTERN  allow network access to HOST[:PORT]
-x, --deny-net PATTERN   deny network access to HOST[:PORT]
    --passthrough-net PATTERN
                         with --log-net, tunnel HOST[:PORT] without decrypting it
-c, --config FILE        use this config file instead of ~/.sbrt/sbrt.hcl
    --log-files FILE     log every path the command tries to use
    --log-procs FILE     log the processes the command forks, execs and signals
    --log-net FILE       decrypt and log the command's HTTP and HTTPS requests
    --log-net-bodies N   log up to N bytes of each body (default 65536; 0 for none)
    --dry-run            print the resolved policy and bwrap command
-v                       verbose
```

## Seeing what was blocked

When a run ends, `sbrt` lists the hosts it blocked:

```
sbrt: blocked 2 hosts: sentry.io:443, github.com:22
```

To see file and process activity, log it:

```
sbrt --log-files files.log --log-procs procs.log -- npm test
```

- `files.log` records each path the command tried to use, labelled `read`, `write`, `deny` or `outside` (not granted).
- `procs.log` records each exec (with its arguments), fork, exit and signal.

Each log ends with a summary on stderr, such as `sbrt: 3 paths outside your grants: …` or `sbrt: ran 12 processes: …`. Logging slows down commands that touch many files, and needs Linux 5.5 or newer.

## Logging network traffic

```
sbrt --log-net net.log -- claude
```

With `--log-net`, the proxy decrypts HTTPS and writes every request to `net.log` as JSON lines: method, URL, status, headers, and the first 64 KiB of each body (`--log-net-bodies N` to change it, 0 for sizes only). Blocked connections and failed TLS handshakes are logged too, and the run ends with a summary such as `sbrt: 214 requests to 3 hosts: api.anthropic.com (201), …`.

How it works: `sbrt` makes a new CA for each run, keeps its key in memory, and makes the sandbox trust it. It binds a bundle of your system roots plus that CA over the system CA bundle, and sets `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`, `AWS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS`, which then can't be listed in `env`. The CA can only sign names in `network.allow`. The proxy checks each server's real certificate against your host's roots (including a host `SSL_CERT_FILE`), and refuses a request whose `Host` header or TLS server name differs from the host it connected to.

- **Secrets:** `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, and headers or query parameters with names containing `token`, `secret`, `key`, `password`, `auth`, `sig`, `session` or `credential` are written as `<redacted N bytes>`. Bodies are not redacted and can hold secrets, such as OAuth token exchanges, so the log is written with mode 0600.
- **Passthrough:** clients that pin certificates, use client certificates, or ignore the variables above fail. The summary lists those hosts. Add them to `network.passthrough` or `--passthrough-net` to tunnel them without decrypting; the log then records only bytes sent and received.
- **Not covered:** Java (its own keystore), Python code using `certifi` without `REQUESTS_CA_BUNDLE`, and programs that read OpenSSL's hashed `/etc/ssl/certs` directory instead of the bundle file. `--dry-run --log-net FILE` shows the bundles and variables that would be set.

## Exit codes

`sbrt` exits with the command's exit code, or 128 plus the signal number if the command was killed by a signal. If the sandbox itself fails to start, `sbrt` exits with 125 and prints an `sbrt:` message; a command that exits with 125 itself gets no message.

## Things to know

- **Grant directories for files that are saved atomically.** Many tools save by writing a temp file and renaming it over the original. With only the file granted, the temp file can't be created, and a file granted separately inside a writable directory can't be renamed over (`EBUSY`). Grant the containing directory.
- **Paths that don't exist are skipped** (shown with `-v`). To allow a path that will be created later, grant its parent.
- **A read-only `~` exposes everything under it** except the `deny` list. To tighten it, remove `"~"` and list the paths tools need.
- **`HOME`, `TMPDIR` and the proxy variables are set by `sbrt`** and can't be listed in `env`. The proxy variables are set only when `network.allow` is non-empty. Programs that ignore them can't connect.
- **No ssh.** Use git over https. If you grant ssh keys, you can route ssh through the proxy with OpenBSD netcat, with the host and port 22 in `allow`: `ssh -o ProxyCommand='nc -X connect -x 127.0.0.1:3128 %h %p' …`
- **If the sandbox won't start**, `sbrt` prints hints about sysctls that block unprivileged user namespaces, such as `kernel.apparmor_restrict_unprivileged_userns=1` on Ubuntu 24.04.
- **Logging limitations:**
  - The file log records attempts, not results.
  - While logging, `io_uring` is refused (programs fall back to normal syscalls), and 32-bit programs don't run.
  - In the process log, an exit status occasionally shows as `?` when the parent reaped the child in a way `sbrt` couldn't see.
  - A program whose signal handlers don't use `SA_RESTART` can see a stray `EINTR` while logging is on.
  - The process log can contain secrets passed on command lines, so it's written with mode 0600.

See [DESIGN.md](DESIGN.md) for why `sbrt` works the way it does.
