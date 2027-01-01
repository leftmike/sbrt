package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/leftmike/sbrt/config"
	"github.com/leftmike/sbrt/inner"
	"github.com/leftmike/sbrt/jsonlog"
	"github.com/leftmike/sbrt/policy"
	"github.com/leftmike/sbrt/proxy"
	"github.com/leftmike/sbrt/sandbox"
	"github.com/leftmike/sbrt/tracelog"
)

const exitSetup = 125

const usage = `Usage:
  sbrt [flags] [--] command [args...]   run command in the sandbox
  sbrt init [-o FILE] [--force]          write a starter config

Run flags:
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
`

type app struct {
	home       string
	cwd        string
	environ    []string
	stdout     io.Writer
	stderr     io.Writer
	goos       string
	self       string
	sandbox    func() (sandbox.Sandbox, error)
	checkTrace func() error
	now        func() time.Time
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "__inner" {
		os.Exit(inner.Main(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "__trace" {
		os.Exit(inner.TraceMain(os.Args[2:]))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sbrt: %v\n", err)
		os.Exit(exitSetup)
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sbrt: %v\n", err)
		os.Exit(exitSetup)
	}
	a := &app{
		home:       home,
		cwd:        cwd,
		environ:    os.Environ(),
		stdout:     os.Stdout,
		stderr:     os.Stderr,
		goos:       runtime.GOOS,
		sandbox:    func() (sandbox.Sandbox, error) { return sandbox.New(os.Stdin, os.Stdout, os.Stderr) },
		checkTrace: sandbox.CheckTrace,
	}
	if self, err := os.Executable(); err == nil {
		a.self = self
	}
	os.Exit(a.main(os.Args[1:]))
}

func (a *app) main(args []string) int {
	var err error
	code := 0
	if len(args) > 0 && args[0] == "init" {
		err = a.cmdInit(args[1:])
	} else {
		code, err = a.cmdRun(args)
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "sbrt: %v\n", err)
		return exitSetup
	}
	return code
}

func (a *app) flagSet(name string) *flag.FlagSet {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(a.stderr)
	set.Usage = func() { fmt.Fprint(a.stderr, usage) }
	return set
}

type listFlag struct {
	name    string
	entries *[]config.Entry
}

func (l listFlag) String() string { return "" }

func (l listFlag) Set(v string) error {
	*l.entries = append(*l.entries, config.Entry{Value: v, Origin: "flag -" + l.name})
	return nil
}

type onceFlag string

func (s *onceFlag) String() string { return string(*s) }

func (s *onceFlag) Set(v string) error {
	if *s != "" {
		return errors.New("only one config file can be given")
	}
	*s = onceFlag(v)
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (a *app) abs(path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(a.cwd, path)
	}
	return filepath.Clean(path)
}

func (a *app) cmdRun(args []string) (int, error) {
	set := a.flagSet("sbrt")
	flags := &config.Config{}
	for _, f := range []struct {
		short, long string
		dst         *[]config.Entry
	}{
		{"r", "read", &flags.Read},
		{"w", "write", &flags.Write},
		{"d", "deny", &flags.Deny},
		{"e", "env", &flags.Env},
		{"a", "allow-net", &flags.Allow},
		{"x", "deny-net", &flags.DenyNet},
		{"", "passthrough-net", &flags.Passthrough},
	} {
		if f.short != "" {
			set.Var(listFlag{f.short, f.dst}, f.short, "")
		}
		set.Var(listFlag{f.long, f.dst}, f.long, "")
	}
	var configPath onceFlag
	set.Var(&configPath, "c", "")
	set.Var(&configPath, "config", "")
	dryRun := set.Bool("dry-run", false, "")
	verbose := set.Bool("v", false, "")
	traceFile := set.String("trace-file", "", "")
	noTrace := set.Bool("no-trace", false, "")
	if err := set.Parse(args); err != nil {
		return 0, err
	}
	command := set.Args()
	if *noTrace && *traceFile != "" {
		return 0, errors.New("--trace-file and --no-trace can't be used together")
	}
	tracing := !*noTrace
	if len(command) == 0 && !*dryRun {
		set.Usage()
		return 0, errors.New("no command given")
	}

	cfg, err := a.loadConfig(string(configPath))
	if err != nil {
		return 0, err
	}
	if cfg == nil {
		if len(flags.Read)+len(flags.Write) == 0 {
			return 0, fmt.Errorf("no config found at %s; run 'sbrt init'", config.GlobalPath(a.home))
		}
		cfg = &config.Config{}
	}
	cfg.Add(flags)

	// ~/.sbrt must exist before resolving, or it gets no mask and a writable
	// home would let the sandbox plant a global config for later runs.
	if err := os.MkdirAll(config.Dir(a.home), 0o700); err != nil {
		return 0, err
	}
	p, err := policy.Resolve(policy.Input{
		Config:  cfg,
		Home:    a.home,
		Cwd:     a.cwd,
		Environ: a.environ,
		Command: command,
		Inspect: tracing,
	})
	if err != nil {
		return 0, err
	}

	tracePath := ""
	if tracing {
		if *traceFile != "" {
			tracePath = a.abs(*traceFile)
		} else {
			tracePath = filepath.Join(config.Dir(a.home), "trace", "<time>-<pid>.jsonl")
		}
	}
	if *dryRun {
		return 0, a.printPolicy(cfg, p, *verbose, tracePath)
	}
	if *verbose {
		for _, s := range p.Skipped {
			fmt.Fprintf(a.stderr, "sbrt: skipped %s (%s; %s)\n", s.Path, s.Reason, s.Origin)
		}
		if len(p.EnvMissing) > 0 {
			fmt.Fprintf(a.stderr, "sbrt: env not set on host: %s\n", strings.Join(p.EnvMissing, " "))
		}
	}
	sb, err := a.sandbox()
	if err != nil {
		return 0, err
	}
	if tracing && a.checkTrace != nil {
		if err := a.checkTrace(); err != nil {
			return 0, err
		}
	}

	var trace *jsonlog.Writer
	if tracing {
		if *traceFile == "" {
			dir := filepath.Join(config.Dir(a.home), "trace")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return 0, err
			}
			tracePath = filepath.Join(dir, fmt.Sprintf("%s-%d.jsonl", a.clock().Format("20060102-150405"), os.Getpid()))
		}
		f, err := os.OpenFile(tracePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		trace = jsonlog.NewWriter(f)
		err = tracelog.WriteRun(trace, tracelog.RunRecord{Time: a.clock(), Event: "start",
			Argv: append([]string{"sbrt"}, args...), Cwd: a.cwd, Config: cfg.File},
			jsonlog.Int("sbrt.trace.version", jsonlog.Version), jsonlog.Str("service.name", "sbrt"),
			jsonlog.Str("service.version", version()), jsonlog.Str("service.instance.id", jsonlog.InstanceID()),
			jsonlog.Int("sbrt.host_pid", int64(os.Getpid())))
		if err != nil {
			return 0, err
		}
		if *traceFile == "" {
			if err := linkLatest(tracePath); err != nil {
				return 0, err
			}
		}
		if *verbose {
			fmt.Fprintf(a.stderr, "sbrt: trace in %s\n", tracePath)
		}
	}

	var ro sandbox.RunOptions
	var prx *proxy.Proxy
	if len(p.Allow) > 0 {
		dir, err := prepareRunDir(a.home)
		if err != nil {
			return 0, err
		}
		defer os.RemoveAll(dir)
		ro.Proxy.Socket = filepath.Join(dir, "proxy.sock")
		l, err := listenUnix(ro.Proxy.Socket)
		if err != nil {
			return 0, err
		}
		prx = &proxy.Proxy{Allow: p.Allow, Deny: p.Deny}
		if p.Inspect {
			if prx.CA, err = proxy.NewCA(p.Allow); err != nil {
				return 0, err
			}
			if ro.Trust, err = writeTrust(dir, prx.CA, a.environ); err != nil {
				return 0, err
			}
			prx.NetLog = &proxy.NetLog{Out: trace, BodyLimit: proxy.DefaultBodyLimit}
			prx.Passthrough = p.Passthrough
		}
		if tracing {
			var relay int
			started := make(chan struct{})
			ro.Started = func(pid int) { relay = pid; close(started) }
			prx.RelayPid = func() int { <-started; return relay }
		}
		if *verbose {
			prx.Log = a.stderr
		}
		go prx.Serve(l)
		defer prx.Close()
	}

	var fl *tracelog.FileLog
	var pl *tracelog.ProcLog
	if tracing {
		fl = &tracelog.FileLog{Policy: p, Out: trace}
		pl = &tracelog.ProcLog{Out: trace}
		ro.TraceFiles, ro.TraceProcs = true, true
		ro.Trace = func(r io.Reader) { tracelog.Consume(r, fl, pl, nil) }
	}

	code, err := sb.Run(context.Background(), p, ro)
	if prx != nil {
		prx.Close()
	}
	if tracing {
		if *verbose {
			if s := pl.Summary(5); s != "" {
				fmt.Fprintln(a.stderr, s)
			}
			if prx != nil && prx.NetLog != nil {
				for _, s := range prx.NetLog.Summary(5) {
					fmt.Fprintln(a.stderr, s)
				}
			}
			if s := tracelog.FilesSummary(fl.Missed(), a.home, 5); s != "" {
				fmt.Fprintln(a.stderr, s)
			}
		}
		if prx != nil && prx.NetLog != nil {
			if s := prx.NetLog.Failures(5); s != "" {
				fmt.Fprintln(a.stderr, s)
			}
		}
	}
	if prx != nil {
		if s := proxy.Summary(prx.Blocked(), 5); s != "" {
			fmt.Fprintln(a.stderr, s)
		}
	}
	if tracing {
		end := tracelog.RunRecord{Time: a.clock(), Event: "end"}
		if err != nil {
			end.Error = err.Error()
		} else {
			end.ExitCode = &code
		}
		tracelog.WriteRun(trace, end)
	}
	return code, err
}

// linkLatest points latest, next to path, at path by renaming a new link over
// it, so latest is never missing or broken.
func linkLatest(path string) error {
	dir := filepath.Dir(path)
	tmp := filepath.Join(dir, fmt.Sprintf(".latest-%d", os.Getpid()))
	os.Remove(tmp)
	if err := os.Symlink(filepath.Base(path), tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, "latest")); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func (a *app) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		return bi.Main.Version
	}
	return ""
}

func (a *app) loadConfig(explicit string) (*config.Config, error) {
	if explicit != "" {
		return config.LoadFile(a.abs(explicit))
	}
	global := config.GlobalPath(a.home)
	if exists(global) {
		return config.LoadFile(global)
	}
	return nil, nil
}

func (a *app) printPolicy(cfg *config.Config, p *policy.Policy, verbose bool, tracePath string) error {
	w := a.stdout
	file := cfg.File
	if file == "" {
		file = "(none; flags only)"
	}
	fmt.Fprintf(w, "config file: %s\n", file)

	fmt.Fprintln(w, "\nfilesystem:")
	for _, r := range p.Rules {
		line := fmt.Sprintf("  %-6s %s", r.Access, r.Path)
		if r.Source != r.Path {
			line += " -> " + r.Source
		}
		if r.Written != "" {
			line += " (written as " + r.Written + ")"
		}
		if r.Pin {
			line += " (pinned: holds a read-only or hidden path)"
		}
		fmt.Fprintln(w, line)
	}
	for _, m := range p.Masks {
		fmt.Fprintf(w, "  %-6s %s\n", "mask", m.Path)
	}
	for _, ph := range p.Placeholders {
		fmt.Fprintf(w, "  %-6s %s (empty, read-only)\n", "empty", ph)
	}
	if len(p.Skipped) > 0 && !verbose {
		fmt.Fprintf(w, "\nskipped: %d paths (missing, or deny outside every grant; -v lists them)\n", len(p.Skipped))
	} else if len(p.Skipped) > 0 {
		fmt.Fprintln(w, "\nskipped:")
		for _, s := range p.Skipped {
			fmt.Fprintf(w, "  %s (%s; %s)\n", s.Path, s.Reason, s.Origin)
		}
	}

	var names []string
	for _, kv := range p.Env {
		k, _, _ := strings.Cut(kv, "=")
		names = append(names, k)
	}
	fmt.Fprintf(w, "\nenv: %s\n", strings.Join(names, " "))
	if len(p.EnvMissing) > 0 {
		fmt.Fprintf(w, "env not set on host: %s\n", strings.Join(p.EnvMissing, " "))
	}

	fmt.Fprintln(w, "\nnetwork:")
	if len(p.Allow) == 0 {
		fmt.Fprintln(w, "  (none: no network access)")
	}
	for _, hp := range p.Allow {
		fmt.Fprintf(w, "  allow %s\n", hp)
	}
	for _, hp := range p.Deny {
		fmt.Fprintf(w, "  deny  %s\n", hp)
	}
	for _, hp := range p.Passthrough {
		fmt.Fprintf(w, "  passthrough %s\n", hp)
	}

	if tracePath == "" {
		fmt.Fprintln(w, "\ntrace: off")
	} else {
		fmt.Fprintln(w, "\ntrace:")
		fmt.Fprintf(w, "  file   %s\n", tracePath)
		if !p.Inspect {
			fmt.Fprintln(w, "  tls    (off: no network access is allowed)")
		} else {
			fmt.Fprintf(w, "  bodies up to %d bytes\n", proxy.DefaultBodyLimit)
			fmt.Fprintf(w, "  ca     %s, bundle %s\n", inner.CACert, inner.CABundle)
			for _, d := range p.TrustDests {
				fmt.Fprintf(w, "  bundle over %s\n", d)
			}
			var env []string
			for _, kv := range sandbox.TrustEnv() {
				k, _, _ := strings.Cut(kv, "=")
				env = append(env, k)
			}
			fmt.Fprintf(w, "  env    %s\n", strings.Join(env, " "))
		}
	}

	fmt.Fprintln(w, "\nbwrap command:")
	opts := sandbox.Options{Self: a.self, StatusFD: 3, SeccompFD: 4}
	if len(p.Allow) > 0 {
		opts.ProxySocket = filepath.Join(config.Dir(a.home), "run", "<pid>", "proxy.sock")
	}
	if p.Inspect {
		opts.Trust = sandbox.TrustFiles{
			Cert:   filepath.Join(config.Dir(a.home), "run", "<pid>", "ca.pem"),
			Bundle: filepath.Join(config.Dir(a.home), "run", "<pid>", "ca-bundle.pem"),
		}
	}
	args, err := sandbox.BwrapArgs(p, opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "  %s\n", sandbox.FormatCommand("bwrap", args))
	return nil
}

func (a *app) cmdInit(args []string) error {
	set := a.flagSet("sbrt init")
	out := set.String("o", "", "")
	force := set.Bool("force", false, "")
	if err := set.Parse(args); err != nil {
		return err
	}
	if set.NArg() > 0 {
		return fmt.Errorf("init: unexpected argument %q", set.Arg(0))
	}

	text := config.InitTemplate(a.goos, exists)
	if *out == "-" {
		_, err := io.WriteString(a.stdout, text)
		return err
	}

	path := config.GlobalPath(a.home)
	if *out != "" {
		path = a.abs(*out)
	} else if err := os.MkdirAll(config.Dir(a.home), 0o700); err != nil {
		return err
	}

	mode := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if *force {
		mode = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, mode, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists; use --force to overwrite it", path)
	} else if err != nil {
		return err
	}
	if _, err := io.WriteString(f, text); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "wrote %s\n", path)
	return nil
}
