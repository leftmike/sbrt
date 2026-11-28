# sbrt

`sbrt` runs a command, typically a coding agent, in a sandbox where nothing is allowed unless you allow it:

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
  allow = ["api.anthropic.com:443", "*.github.com", "proxy.golang.org:443"]
  deny  = ["gist.github.com"]
}
```

- **Paths:** `~` is your home directory, and relative paths are relative to the current directory. The most specific path wins, so `read = [".git/hooks"]` makes hooks read-only inside a writable project. If a path is listed more than once, the most restrictive entry wins.
- **Env:** `NAME` passes the host value through, `PREFIX*` passes through every matching variable, and `NAME=VALUE` sets a value.
- **Network:** patterns are `HOST[:PORT]`, and no port means any port. In a hostname, `*` matches within one label, and a leading `*.` matches any subdomain. `deny` always wins over `allow`. IPs and CIDRs work too. Private and loopback addresses need an explicit IP or CIDR `allow` entry.

Flags add to the config for a single run:

```
-r, --read PATH          grant read access
-w, --write PATH         grant read and write access
-d, --deny PATH          hide a path inside a grant
-e, --env NAME[=VALUE]   pass through or set an environment variable
-a, --allow-net PATTERN  allow network access to HOST[:PORT]
-x, --deny-net PATTERN   deny network access to HOST[:PORT]
-c, --config FILE        use this config file instead of ~/.sbrt/sbrt.hcl
    --log-files FILE     log every path the command tries to use
    --log-procs FILE     log the processes the command forks, execs and signals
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

## Exit codes

`sbrt` exits with the command's exit code, or 128 plus the signal number if the command was killed by a signal. If the sandbox itself fails to start, `sbrt` exits with 125.
