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

The config `sbrt init` writes grants read access to system paths and your home directory, write access to the current directory and common build and package caches (`~/.cache`, `~/go`, `~/.npm`, `~/.cargo/registry` and others), and hides common secret locations such as `~/.ssh` and `~/.aws`. It passes through common editor and toolchain variables (`EDITOR`, `GOPATH`, `CARGO_HOME`, `VIRTUAL_ENV` and others), and allows HTTPS to GitHub, GitLab, Bitbucket and the Go, npm, PyPI, crates.io, RubyGems and Maven registries. Edit it to suit.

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
- **Network:** patterns are `HOST[:PORT]`, and no port means any port. In a hostname, `*` matches within one label, and a leading `*.` matches any subdomain. `deny` always wins over `allow`. IPs and CIDRs work too. Private and loopback addresses need an explicit IP or CIDR `allow` entry. `passthrough` uses the same patterns and lists hosts to tunnel without decrypting (see below).

Flags add to the config for a single run:

```
-r, --read PATH          grant read access
-w, --write PATH         grant read and write access
-d, --deny PATH          hide a path inside a grant
-e, --env NAME[=VALUE]   pass through or set an environment variable
-a, --allow-net PATTERN  allow network access to HOST[:PORT]
-x, --deny-net PATTERN   deny network access to HOST[:PORT]
    --passthrough-net PATTERN
                         tunnel HOST[:PORT] without decrypting it
-c, --config FILE        use this config file instead of ~/.sbrt/sbrt.hcl
    --trace-file FILE    write the trace to FILE instead of ~/.sbrt/trace
    --no-trace           don't trace files, processes or network requests
    --dry-run            print the resolved policy and bwrap command
-v                       verbose
```

## Tracing

Every run is traced to `~/.sbrt/trace/<time>-<pid>.jsonl` (mode 0600, in a 0700 directory the sandbox can't see), and `~/.sbrt/trace/latest` links to the newest one. `--trace-file FILE` writes it somewhere else, and `--no-trace` turns tracing off. Tracing isn't part of the config file, since it isn't a permission.

Each line of the trace is one record, a flat JSON object. It starts with `time` (UTC, with nanoseconds), `event` and `severity` (WARN for denied or ungranted paths, blocked connections and failed requests; ERROR if the sandbox failed), followed by the event's attributes:

```json
{"time":"2026-12-07T19:57:36.123456789Z","event":"sbrt.file","severity":"INFO","process.pid":42,"sbrt.syscall":"openat","sbrt.file.access":"create","sbrt.file.flags":577,"sbrt.file.class":"write","file.path":"/home/me/x"}
```

- `sbrt.run.start`, `sbrt.run.end`: the first record has sbrt's arguments, the working directory, the config file, `service.version`, `service.instance.id` (unique per run), `sbrt.host_pid` (sbrt's own pid; every `process.pid` is one inside the sandbox) and `sbrt.trace.version` (the version of this format); the last has the exit code, or the error if the sandbox failed.
- `sbrt.file`: each path the command tried to use, with the pid and the syscall.
  - `sbrt.file.access` is what the call was for: `read`, `write`, `create`, `delete`, `rename`, `link`, `exec`, `stat` or `other` (changing directory, or a file's mode, owner or times). It's an attempt: the record is written before the call runs, so it doesn't say whether the call succeeded.
  - `sbrt.file.flags` has the raw flags of an `open`. `create` means `O_CREAT` was set, so the file may already have existed.
  - `sbrt.file.role` is `from` or `to` for the two records of a rename or hard link.
  - `sbrt.file.class` is what your grants allow for the path: `read`, `write`, `deny`, `outside` (not granted), `sbrt` or `sandbox`.
- `sbrt.proc.exec`, `.fork`, `.exit`, `.signal`: each exec (with its arguments and working directory), fork, exit and signal.
  - An exec also has `process.environment_variable.<name>` for `CLAUDE_CODE_SESSION_ID`, `CODEX_THREAD_ID` and `AI_AGENT`, if they're set. No other variable is ever recorded.
- `sbrt.net.request`: each decrypted request with method, URL, status, headers (`http.request.header.*`) and the first 128 KiB of each body. `sbrt.net.connect`, `.tunnel`, `.deny` and `.tls_error` record connects, passthrough tunnels, blocked connections and failed TLS handshakes.
  - `sbrt.conn` numbers the client's connection to the proxy, and `process.pid` is the process that opened it. The pid is left out if the process was gone before it could be found, or if it connected to the proxy's socket directly instead of through `HTTP_PROXY`.

Attributes use OpenTelemetry semantic convention names where there is one (`file.path`, `process.command_args`, `url.full`, …) and an `sbrt.` prefix otherwise. `jq` can select on them directly:

```
jq -c 'select(.event == "sbrt.file" and ."sbrt.file.class" == "deny")' ~/.sbrt/trace/latest
```

To match a trace to an agent's own session:

| Agent | Commands it runs | Requests it sends |
|---|---|---|
| Claude Code | `CLAUDE_CODE_SESSION_ID` | `x-claude-code-session-id` |
| Codex | `CODEX_THREAD_ID` | `thread-id` |

Both IDs are in the name of the agent's session file. gait has no session ID.

When a run ends, `sbrt` lists the hosts it blocked and any hosts whose TLS interception failed:

```
sbrt: blocked 2 hosts: sentry.io:443, github.com:22
```

With `-v` it also prints where the trace is, the processes it ran, the requests it made and the paths outside your grants, such as `sbrt: 3 paths outside your grants: …`.

Tracing needs Linux 5.5 or newer; on older kernels `sbrt` refuses to run unless you pass `--no-trace`. Traces are never deleted, so clean up `~/.sbrt/trace` yourself.

### TLS inspection

When the config allows any network access, the proxy decrypts HTTPS so it can trace requests. `sbrt` makes a new CA for each run, keeps its key in memory, and makes the sandbox trust it. It binds a bundle of your system roots plus that CA over the system CA bundle, and sets `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`, `AWS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS`, which then can't be listed in `env`. The CA can only sign names in `network.allow`. The proxy checks each server's real certificate against your host's roots (including a host `SSL_CERT_FILE`), and refuses a request whose `Host` header or TLS server name differs from the host it connected to. Tunnels whose traffic isn't TLS pass through untouched.

- **Secrets:** `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, and headers or query parameters with names containing `token`, `secret`, `key`, `password`, `auth`, `sig`, `session` or `credential` are written as `<redacted N bytes>`. The exception is `X-Claude-Code-Session-Id`, which is kept. Bodies are not redacted and can hold secrets, such as OAuth token exchanges.
- **Passthrough:** clients that pin certificates, use client certificates, or ignore the variables above fail. The end-of-run summary lists those hosts. Add them to `network.passthrough` or `--passthrough-net` to tunnel them without decrypting; the trace then records only bytes sent and received.
- **Not covered:** Java (its own keystore), Python code using `certifi` without `REQUESTS_CA_BUNDLE`, and programs that read OpenSSL's hashed `/etc/ssl/certs` directory instead of the bundle file. `--dry-run` shows the bundles and variables that would be set.

## Exit codes

`sbrt` exits with the command's exit code, or 128 plus the signal number if the command was killed by a signal. If the sandbox itself fails to start, `sbrt` exits with 125 and prints an `sbrt:` message; a command that exits with 125 itself gets no message.

## Things to know

- **Grant directories for files that are saved atomically.** Many tools save by writing a temp file and renaming it over the original. With only the file granted, the temp file can't be created, and a file granted separately inside a writable directory can't be renamed over (`EBUSY`). Grant the containing directory.
- **Paths that don't exist are skipped** (shown with `-v`). To allow a path that will be created later, grant its parent.
- **A read-only `~` exposes everything under it** except the `deny` list. To tighten it, remove `"~"` and list the paths tools need.
- **`HOME`, `TMPDIR` and the proxy variables are set by `sbrt`** and can't be listed in `env`. The proxy variables are set only when `network.allow` is non-empty. Programs that ignore them can't connect.
- **No ssh.** Use git over https. If you grant ssh keys, you can route ssh through the proxy with OpenBSD netcat, with the host and port 22 in `allow`: `ssh -o ProxyCommand='nc -X connect -x 127.0.0.1:3128 %h %p' …`
- **If the sandbox won't start**, `sbrt` prints hints about sysctls that block unprivileged user namespaces, such as `kernel.apparmor_restrict_unprivileged_userns=1` on Ubuntu 24.04.
- **Tracing limitations:**
  - Tracing slows down commands that touch many files.
  - `file` records are attempts, not results.
  - While tracing, `io_uring` is refused (programs fall back to normal syscalls), and 32-bit programs don't run.
  - An exit status occasionally shows as `?` when the parent reaped the child in a way `sbrt` couldn't see.
  - A program whose signal handlers don't use `SA_RESTART` can see a stray `EINTR` while tracing is on.
  - Traces can contain secrets from command lines and request bodies.

See [DESIGN.md](DESIGN.md) for why `sbrt` works the way it does.
