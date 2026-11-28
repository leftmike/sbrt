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
	"strings"

	"golang.org/x/term"

	"github.com/leftmike/sbrt/config"
	"github.com/leftmike/sbrt/inner"
	"github.com/leftmike/sbrt/policy"
	"github.com/leftmike/sbrt/proxy"
	"github.com/leftmike/sbrt/sandbox"
	"github.com/leftmike/sbrt/tracelog"
	"github.com/leftmike/sbrt/trust"
)

const exitSetup = 125

const usage = `Usage:
  sbrt [flags] [--] command [args...]   run command in the sandbox
  sbrt init [-o FILE] [--force]          write a starter config
  sbrt trust [--yes] [FILE]              approve a project sbrt.hcl
  sbrt untrust [FILE]                    remove an approval

Run flags:
  -r, --read PATH          grant read access
  -w, --write PATH         grant read and write access
  -d, --deny PATH          hide a path inside a grant
  -e, --env NAME[=VALUE]   pass through or set an environment variable
  -a, --allow-net PATTERN  allow network access to HOST[:PORT]
  -x, --deny-net PATTERN   deny network access to HOST[:PORT]
  -c, --config FILE        use this config file instead of ./sbrt.hcl or ~/.sbrt/sbrt.hcl
      --log-files FILE     log every path the command tries to use
      --log-procs FILE     log the processes the command forks, execs and signals
      --dry-run            print the resolved policy and bwrap command
  -v                       verbose
`

type app struct {
	home    string
	cwd     string
	environ []string
	stdin   io.Reader
	stdout  io.Writer
	stderr  io.Writer
	isTTY   func() bool
	goos    string
	self    string
	sandbox func() (sandbox.Sandbox, error)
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
		home:    home,
		cwd:     cwd,
		environ: os.Environ(),
		stdin:   os.Stdin,
		stdout:  os.Stdout,
		stderr:  os.Stderr,
		isTTY:   func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		goos:    runtime.GOOS,
		sandbox: func() (sandbox.Sandbox, error) { return sandbox.New(os.Stdin, os.Stdout, os.Stderr) },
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
	} else if len(args) > 0 && args[0] == "trust" {
		err = a.cmdTrust(args[1:])
	} else if len(args) > 0 && args[0] == "untrust" {
		err = a.cmdUntrust(args[1:])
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

func (a *app) trustPath() string {
	return filepath.Join(config.Dir(a.home), "trusted")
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
	} {
		set.Var(listFlag{f.short, f.dst}, f.short, "")
		set.Var(listFlag{f.long, f.dst}, f.long, "")
	}
	var configPath onceFlag
	set.Var(&configPath, "c", "")
	set.Var(&configPath, "config", "")
	dryRun := set.Bool("dry-run", false, "")
	verbose := set.Bool("v", false, "")
	logFiles := set.String("log-files", "", "")
	logProcs := set.String("log-procs", "", "")
	if err := set.Parse(args); err != nil {
		return 0, err
	}
	command := set.Args()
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

	p, err := policy.Resolve(policy.Input{
		Config:  cfg,
		Home:    a.home,
		Cwd:     a.cwd,
		Environ: a.environ,
		Command: command,
	})
	if err != nil {
		return 0, err
	}

	if *dryRun {
		return 0, a.printPolicy(cfg, p, *verbose)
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
		if *verbose {
			prx.Log = a.stderr
		}
		go prx.Serve(l)
		defer prx.Close()
	}

	opened := map[string]io.Writer{}
	openLog := func(name string) (io.Writer, error) {
		path := a.abs(name)
		if w, ok := opened[path]; ok {
			return w, nil
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		w := &tracelog.LockedWriter{W: f}
		opened[path] = w
		return w, nil
	}
	defer func() {
		for _, w := range opened {
			w.(*tracelog.LockedWriter).W.(*os.File).Close()
		}
	}()
	var fl *tracelog.FileLog
	var pl *tracelog.ProcLog
	if *logFiles != "" {
		w, err := openLog(*logFiles)
		if err != nil {
			return 0, err
		}
		fl = &tracelog.FileLog{Policy: p, Out: w}
		ro.TraceFiles = true
	}
	if *logProcs != "" {
		w, err := openLog(*logProcs)
		if err != nil {
			return 0, err
		}
		pl = &tracelog.ProcLog{Out: w}
		ro.TraceProcs = true
	}
	if fl != nil || pl != nil {
		ro.Trace = func(r io.Reader) { tracelog.Consume(r, fl, pl, nil) }
	}

	code, err := sb.Run(context.Background(), p, ro)
	if fl != nil {
		if s := tracelog.FilesSummary(fl.Missed(), a.home, 5); s != "" {
			fmt.Fprintln(a.stderr, s)
		}
	}
	if pl != nil {
		if s := pl.Summary(5); s != "" {
			fmt.Fprintln(a.stderr, s)
		}
	}
	if prx != nil {
		if s := proxy.Summary(prx.Blocked(), 5); s != "" {
			fmt.Fprintln(a.stderr, s)
		}
	}
	return code, err
}

func (a *app) loadConfig(explicit string) (*config.Config, error) {
	if explicit != "" {
		return config.LoadFile(a.abs(explicit))
	}
	proj := filepath.Join(a.cwd, config.FileName)
	if exists(proj) {
		return a.loadProject(proj)
	}
	global := config.GlobalPath(a.home)
	if exists(global) {
		return config.LoadFile(global)
	}
	return nil, nil
}

func (a *app) loadProject(path string) (*config.Config, error) {
	key, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	content, err := os.ReadFile(key)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Parse(content, key)
	if err != nil {
		return nil, err
	}
	store, err := trust.Load(a.trustPath())
	if err != nil {
		return nil, err
	}
	status, old := store.Check(key, content)
	if status == trust.Trusted {
		return cfg, nil
	}
	if !a.isTTY() {
		return nil, fmt.Errorf("%s is not trusted; run 'sbrt trust' to approve it, or use --config %s",
			key, config.GlobalPath(a.home))
	}
	trust.Describe(a.stderr, key, status, old, content, cfg, a.home, filepath.Dir(key))
	if !trust.Ask(a.stdin, a.stderr, "Trust ./"+config.FileName+"?") {
		return nil, fmt.Errorf("%s was not trusted; nothing was run", key)
	}
	store.Approve(key, content)
	if err := store.Save(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (a *app) printPolicy(cfg *config.Config, p *policy.Policy, verbose bool) error {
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

	fmt.Fprintln(w, "\nbwrap command:")
	opts := sandbox.Options{Self: a.self, StatusFD: 3, SeccompFD: 4}
	if len(p.Allow) > 0 {
		opts.ProxySocket = filepath.Join(config.Dir(a.home), "run", "<pid>", "proxy.sock")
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

func (a *app) cmdTrust(args []string) error {
	set := a.flagSet("sbrt trust")
	yes := set.Bool("yes", false, "")
	if err := set.Parse(args); err != nil {
		return err
	}
	path, err := a.fileArg(set)
	if err != nil {
		return err
	}
	key, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	content, err := os.ReadFile(key)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(content, key)
	if err != nil {
		return err
	}
	store, err := trust.Load(a.trustPath())
	if err != nil {
		return err
	}
	status, old := store.Check(key, content)
	if status == trust.Trusted {
		fmt.Fprintf(a.stdout, "%s is already trusted\n", key)
		return nil
	}
	trust.Describe(a.stderr, key, status, old, content, cfg, a.home, filepath.Dir(key))
	if !*yes {
		if !a.isTTY() {
			return errors.New("not a terminal; use --yes to approve without a prompt")
		}
		if !trust.Ask(a.stdin, a.stderr, "Trust "+key+"?") {
			return fmt.Errorf("%s was not trusted", key)
		}
	}
	store.Approve(key, content)
	if err := store.Save(); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "trusted %s\n", key)
	return nil
}

func (a *app) cmdUntrust(args []string) error {
	set := a.flagSet("sbrt untrust")
	if err := set.Parse(args); err != nil {
		return err
	}
	path, err := a.fileArg(set)
	if err != nil {
		return err
	}
	key := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		key = resolved
	}
	store, err := trust.Load(a.trustPath())
	if err != nil {
		return err
	}
	if !store.Remove(key) {
		return fmt.Errorf("%s is not trusted", key)
	}
	if err := store.Save(); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "untrusted %s\n", key)
	return nil
}

func (a *app) fileArg(set *flag.FlagSet) (string, error) {
	switch set.NArg() {
	case 0:
		return filepath.Join(a.cwd, config.FileName), nil
	case 1:
		return a.abs(set.Arg(0)), nil
	}
	return "", fmt.Errorf("unexpected argument %q", set.Arg(1))
}
