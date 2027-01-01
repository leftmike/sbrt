# sbrt design notes

Why `sbrt` is built the way it is. Most of these explain code that looks more complicated than it needs to be; simplifying it would bring back the problem it solves.

## Configuration

- **One config file per run, never merged.** `--config FILE` replaces `~/.sbrt/sbrt.hcl` instead of adding to it. If configs were merged, a project config could only add access, never remove a global grant such as read access to `~`. It also makes what applies obvious: `--dry-run` names one file. The cost is that every config is complete on its own, system paths included, with no `include`.
- **Nothing is read from the current directory.** A cloned repo can't ship a config that grants itself access, so there is nothing to trust or approve.
- **Nothing is granted implicitly.** There are no built-in system paths; `sbrt init` writes them into the file, where they can be seen and edited. Only the candidates that exist on the machine are written.
- **When the same path is in more than one list, the most restrictive entry wins.** That keeps flags safe to combine with the file: if the file denies `~/.ssh`, `-w ~/.ssh` can't undo it.
- **Filesystem `deny` uses specificity, network `deny` always wins.** Paths nest, so "most specific wins" works naturally and lets a grant inside a denied directory be visible again. Host wildcards don't nest cleanly, so for the network `deny` exists only to cut exceptions out of broad allows.
- **The config is evaluated with a nil `EvalContext`**, so HCL variables and functions (`env.HOME`, `file(...)`) are rejected. `version` is decoded first, so a newer schema gets "needs a newer sbrt" rather than an unknown-attribute error.

## Filesystem

- **Most specific wins is implemented by mount order.** Rules are emitted shallowest first, so a deeper mount covers a shallower one.
- **Carve-outs inside a write grant are pinned.** The directories between a write grant and a read-only or hidden path inside it are writable, so the sandbox could rename one aside and recreate the path: `mv .git .git-old; mkdir -p .git/hooks` would plant a hook that git outside the sandbox later runs. Linux won't rename or remove a mount point, so `sbrt` binds each of those directories onto itself. Moving files across a pin becomes copy-and-delete (`EXDEV`), which `mv` and git handle. The config file in use gets the same treatment when it's inside a write grant.
- **The config file in use and `~/.sbrt` are masked**, like a `deny` that nothing can override, so an agent can't grant itself more on the next run. `sbrt` creates `~/.sbrt` (0700) before every run, because a path must exist to be masked; otherwise a writable home would let the sandbox plant a global config.
- **Denied files are `/dev/null` on a `nodev` mount**, so opening them fails with `EACCES`. Denied directories are an empty read-only tmpfs.
- **Ungranted `$HOME` and cwd are empty read-only directories**, so tools that expect them don't crash and writes fail loudly with `EROFS` instead of vanishing.
- **Symlinks:** a rule's mount destination is where its path resolves inside the sandbox, walking the mounts already placed. With `~/.ssh -> ~/dotfiles/ssh`, `deny = ["~/.ssh"]` lands on `~/dotfiles/ssh` and hides the keys under both names. Mounting at the symlink itself would make bwrap fail. A deny whose target is outside every grant is skipped; the link dangles, which hides it too.
- **`/run/sbrt` is reserved** for sbrt's binary, the proxy socket and, while tracing, the CA and bundle; a grant that would put host files there is an error.

## Running inside the sandbox

`sbrt` re-runs itself inside the sandbox as `sbrt __inner` (PID 1, bound read-only at `/run/sbrt/sbrt`).

- **Why:** `--unshare-net` leaves only loopback, and the only way out is the bind-mounted proxy socket. Nearly every client expects `HTTP_PROXY` to be a TCP address, and almost none can use a Unix socket, so something must listen on `127.0.0.1:3128` inside the sandbox and relay to the socket.
- **Rejected alternatives:**
  - Opening the listener from the host: entering the sandbox's network means joining its user namespace, which a multithreaded process (every Go program) can't do without cgo that runs before the runtime, as runc does.
  - A virtual network card with pasta or slirp4netns: an external dependency and a userspace network stack in the attack surface.
  - `socat` or a separate helper binary: another dependency or another file to ship.
- **`__inner` is non-dumpable.** It runs as the same user as the command, in the same pid namespace, so the command could otherwise open its fds through `/proc/1/fd` and write made-up records to the trace pipe.
- **The bridge holds no policy.** It copies bytes; every decision is made by the proxy on the host. Killing it only loses the sandbox its own network.
- **The proxy runs only when `allow` is non-empty.** With no allow entries there is no proxy, socket or bridge, and programs fail closed.

## Signals and job control

- **bwrap doesn't forward signals**, dies on SIGTERM/SIGINT (then `--die-with-parent` kills the sandbox), and Linux drops signals sent to a PID-namespace init without a handler. So the host `sbrt` ignores SIGINT and SIGQUIT before starting bwrap, `__inner` is PID 1 with handlers, and SIGTERM/SIGHUP sent to `sbrt` are forwarded to `__inner` and then to the command. Ctrl-C reaches the command through the terminal's process group, not through `sbrt`.
- **Job control:** process groups outside the sandbox's PID namespace have no ID inside it, so an interactive shell couldn't restore the terminal's process group. When `sbrt` is in the terminal's foreground, `__inner` starts the command in its own process group and makes it the foreground group. On Ctrl-Z, `__inner` (waiting with `WUNTRACED`) writes to a pipe on fd 4 and the host stops its own group. On SIGCONT the host writes `f` or `b` to fd 5, and `__inner` gives the terminal back only for `f`.
- **No `--new-session`.** It breaks job control and terminal signals for interactive agents; TIOCSTI is blocked with seccomp instead.
- **No fd leaks into the command.** bwrap passes the seccomp pipe (4), the job-control pipes (5, 6) and the log pipe (7) without close-on-exec. `__inner` marks fds 3-7 close-on-exec, so the command can't forge "stopped" messages or log records.
- **Exit codes:** bwrap reports the exit code on `--json-status-fd`; if it never does, the sandbox wasn't set up and `sbrt` exits 125. `__inner` uses 127 and 126 as shells do.

## Seccomp filter

A classic-BPF program assembled by hand in pure Go (no cgo or libseccomp), passed to bwrap on fd 4.

- **`ioctl` TIOCSTI and TIOCLINUX** get `EPERM`. Only the low 32 bits of the command are compared, because the kernel ignores the rest; comparing all 64 would let `1<<32 | TIOCSTI` through (CVE-2019-10063 in Flatpak).
- **`ptrace`, `process_vm_readv` and `process_vm_writev`** get `EPERM`. The last two read and write another process's memory like `ptrace`, so blocking `ptrace` alone would leave a gap.
- **Architectures:** native and compat tables for amd64 and arm64. On x86_64, x32 syscall numbers (bit 30) are refused, because they'd otherwise get past the native checks.
- **`--disable-userns`** stops nested user namespaces; it needs bwrap 0.8.

## Network proxy

- **HTTP forward proxy** (CONNECT plus absolute-URI plain HTTP). Decisions use the CONNECT target or the URL; the port checked is the destination port, and a `Host` header can't change it (Go ignores it on absolute-URI requests, and the URL's host is forwarded). Plain HTTP passes through with `DisableCompression`, since Go's transport would otherwise add `Accept-Encoding: gzip` and decompress the response itself. TLS is decrypted while tracing (below).
- **No DNS lookup for names that can't be allowed.** A name matched by a hostname `deny`, or by no hostname `allow`, is refused without a lookup; otherwise a sandboxed process could leak data through the queries themselves (`<secret>.attacker.example`).
- **IP and CIDR `allow` entries don't admit hostnames on their own**, since that would mean resolving every name the sandbox asks for. They allow IP-literal requests and unlock private ranges for hostnames a hostname entry already admits.
- **SSRF and rebinding guard:** after resolving, restricted addresses (loopback, private, link-local and metadata addresses, CGNAT, NAT64 and others) are refused unless an IP or CIDR `allow` entry covers them; a hostname wildcard, even `*`, is never enough. IPv4-mapped addresses are unmapped first. The proxy dials the first allowed address and never re-resolves.
- **No SOCKS5 and no ssh relay.** Most tools speak HTTP CONNECT, and `sbrt init` hides `~/.ssh` anyway.
- **Long socket paths:** Unix socket paths are limited to 108 bytes, so with a deep `$HOME` the host binds through `/proc/self/fd/<dirfd>/proxy.sock`.

## TLS inspection

Tracing is on by default, and it turns the proxy into a TLS-terminating one. That changes the trust model, since the proxy becomes the only thing that verifies server certificates. It's the default so every run's traffic is visible; `--no-trace` turns it off.

- **Only TLS is intercepted.** The proxy waits for whichever side of a tunnel sends first. A TLS server never speaks first, so data from upstream means a server-speaks-first protocol (SSH, SMTP) and the tunnel is spliced. If the client speaks first, it's intercepted only when its first byte starts a TLS handshake record (`0x16`). There's no timeout, so no protocol is delayed; the losing side's peeked bytes stay buffered and are forwarded.

- **A new CA for every run, key in memory only.** Only the certificate is written, to the run dir (`~/.sbrt/run/<pid>`, inside the masked `~/.sbrt` and removed at exit). There's no persistent CA to steal, install or forget.
- **The CA is limited by X.509 name constraints** to the `allow` entries (`*.x.com` becomes `x.com`, `api-*.x.com` widens to `x.com`, `*` leaves DNS unconstrained). A kind with no entries is shut off: DNS names are limited to `invalid`, or all IPs are excluded. Go and OpenSSL enforce these, so even a leaked CA is useless outside the allowed hosts. The CA lasts 30 days, since agent sessions can outlast a day; leaves last 24 hours and are re-minted.
- **Leaves have no Common Name.** With no DNS SANs (an IP leaf), OpenSSL checks the CN against the DNS constraints, and `CN=127.0.0.1` against `invalid` failed in curl and Node while Go, which ignores the CN, accepted it.
- **Trust is installed two ways:** the bundle (host roots plus CA) is bound over each system bundle file visible in the sandbox, found by following symlinks as bwrap would, and the usual CA variables point at it. The binding covers tools that read the system file; the variables cover Node, which ships its own roots, and tools that read only a variable. The host roots stay in the bundle so passthrough hosts still verify.
- **The upstream handshake runs inside the client's** (in `GetConfigForClient`). The upstream sees the client's ALPN list, cut to `h2` and `http/1.1`, and its choice is the only protocol offered back, so both sides always speak the same one. If the upstream certificate fails verification, the client's handshake fails too; there's no fallback to plaintext or to accepting the bad certificate.
- **The upstream's name is the CONNECT host, never the client's SNI,** and a mismatched SNI is refused. Decrypted requests must carry the same host in `Host` or `:authority`, which also closes domain fronting through an allowed CDN, something the splice path can't see.
- **Forwarding reuses the upstream connection that was verified,** then dials fresh ones (re-checked against policy) if the upstream closes it. Streaming isn't buffered (`FlushInterval: -1`), compression is passed through untouched, and HTTP upgrades work. A non-HTTP ALPN is refused with a hint to use `passthrough`.
- **Logging tees bodies** while they're forwarded, keeping only the first N bytes, so a large or streamed body costs no extra memory or latency. gzip is decoded for the log only.
- **Rejected alternative: `SSLKEYLOGFILE` and packet capture.** Go ignores the variable, Node needs `--tls-keylog`, and there's no capture point: the sandbox has only loopback and a Unix socket.

## Tracing

- **Not in the config.** The config describes what an agent may do, while tracing is about watching it, so it's controlled only by flags and an agent can't turn it off by editing a config.
- **One file per run** under `~/.sbrt/trace`, as flat JSON lines with OpenTelemetry attribute names. The OTLP file format was used before, but its envelope repeats the resource and scope on every line and wraps every value in its type. That made traces about four times larger and hard to query with `jq`. The cost is that OTLP tools such as the Collector can't read a trace directly.
- **Run details are written once**, in `sbrt.run.start`, with a format version. There, sbrt's own pid is `sbrt.host_pid`, because every `process.pid` is a pid inside the sandbox.
- **Events, not spans.** A record is written when it happens; a span is written only when it ends, so a process span would have to hold its file accesses in memory until it exits and a crash would lose them.
- **The host writes the trace** (mode 0600, since argv and bodies can hold secrets), and `~/.sbrt` is masked, so the sandbox can't read or rewrite it.
- **Network records get their pid from `__inner`.** Only it can see the client, so when tracing it looks up the client's socket in `/proc` and sends the pid ahead of the client's data. The command can connect to the proxy's socket too, so the proxy believes a preamble only if `SO_PEERCRED` says the peer is `__inner`; other connections get no pid.
- **A shared socket belongs to the ancestor.** A child holds all its parent's sockets between fork and exec, so of the processes holding a socket, the one with no ancestor among them is the one that connected. If there are several, the pid is left out rather than guessed.
- **Agent session IDs come from fixed lists in the code**, not the config, because the lists decide what gets written to the trace. `__inner` picks the variables out, so the rest of the environment, which holds secrets, never leaves the sandbox. Codex's `session-id` header stays redacted: the name is generic enough for another client to use for a credential, and its `thread-id` is already readable.
- **Tracing fails closed.** If seccomp user notification isn't available, `sbrt` refuses to run instead of running untraced.

### File and process records

- **Mechanism: seccomp user notification**, which is unprivileged and pure Go. `strace`, fanotify/inotify, FUSE, eBPF/auditd and `LD_PRELOAD` either need root, can't tell who made an access, miss failed attempts, or are easy to bypass. The proc connector needs `CAP_NET_ADMIN`, `ptrace` is blocked by our own filter, and polling `/proc` misses short-lived processes.
- **The `__trace` intermediate.** The filter must cover the command but not `__inner`, which answers the notifications (a process trapping its own syscalls would deadlock). Go can't run code between fork and exec, so `__inner` starts `sbrt __trace`, which locks to one OS thread, installs the filter, sends the listener fd back over a socketpair, and execs the command.
- **The trace is visibility, never enforcement.** The mount namespace decides what's reachable, so the race where a path changes between the check and the call doesn't matter. Calls continue with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
- **File records are attempts.** They're written before the call continues, and with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` the result never comes back, so `sbrt.file.access` says what was tried, not what happened.
- **`io_uring_setup` is refused** while tracing, because io_uring opens files without going through seccomp. 32-bit syscalls get `ENOSYS`, because their numbers aren't in the tables.
- **Records come from `__inner`** as JSON lines on fd 7, so the trace file never has to be reachable from inside.
- **Threads are skipped.** For `clone` the flags are a register, so BPF lets thread creation through. For `clone3` they're in memory BPF can't read, so every `clone3` is trapped and `__inner` drops threads.
- **Every record carries pid and ppid**, because a child's pid isn't known when its parent's fork is trapped; the child's later records link it into the tree.
- **Cost:** about 150 µs per trapped call on WSL2, dominated by context switches. Caching `/proc/<pid>/mem` fds made no measurable difference.

### Exit statuses

- **`exit_group` must not be trapped.** When a signal arrives while a process waits on a notification, the kernel abandons it with `-ERESTARTSYS`. For a handler without `SA_RESTART` that becomes `EINTR`, so `exit_group` returned and glibc's `_exit` hit `hlt`: `sh -c 'ls; sleep 0.1 & kill $!'` died with SIGSEGV in about 40% of runs.
- **Instead, `wait4` and `waitid` are trapped.** Before the call continues, `__inner` logs each zombie child's status from `/proc/<pid>/stat`. `EINTR` from a wait is normal and every program retries it.
- **Blocking waits are held** until a child the wait would accept exits (or stops, with `WUNTRACED`), because otherwise the kernel reaps it with no further notification. The hold is interruptible, so shell traps still run during `wait`. `WCONTINUED` waits aren't held, because a continue can't be seen in `/proc`.
- **`SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` isn't used.** It only narrowed the `exit_group` race, and it would stop traps from running during a held wait.
- **A non-blocking wait right after a kill** races the dying child, so a child that is exiting or has a fatal signal pending gets up to 100 ms to become a zombie first.
- **Fallbacks:** a pidfd watcher for every process seen in an event (signal targets included, opened before the call continues), and orphans reparented to `__inner` are peeked with `WNOWAIT` before being reaped. Each exit is logged once, keyed by pid and start time so a recycled pid is a new process.

## Not done yet

- **macOS:** `sandbox-exec` with a generated SBPL profile: `(deny default)`, `subpath` rules in policy order (later rules override, like the mount order), network only to `localhost:<proxy port>`, and the proxy on loopback TCP. A config written by `sbrt init` is OS-specific, since system paths differ.
- **Windows:** needs a research spike. Candidates are an AppContainer with ACL grants for its SID and a loopback exemption for the proxy, or running inside a WSL2 or Hyper-V utility VM. The policy and proxy split should stay the same.
