package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leftmike/sbrt/config"
	"github.com/leftmike/sbrt/jsonlog"
	"github.com/leftmike/sbrt/policy"
	"github.com/leftmike/sbrt/sandbox"
)

type testApp struct {
	*app
	out, errOut *strings.Builder
	proj        string
}

func newTestApp(t *testing.T) *testApp {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	out, errOut := &strings.Builder{}, &strings.Builder{}
	return &testApp{
		app: &app{
			home:    home,
			cwd:     proj,
			environ: []string{"PATH=/bin", "SECRET=s"},
			stdout:  out,
			stderr:  errOut,
			goos:    "linux",
			self:    "/opt/sbrt",
		},
		out:    out,
		errOut: errOut,
		proj:   proj,
	}
}

func (ta *testApp) write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNoConfig(t *testing.T) {
	ta := newTestApp(t)
	if code := ta.main([]string{"--dry-run", "--", "true"}); code != exitSetup {
		t.Errorf("exit %d", code)
	}
	if !strings.Contains(ta.errOut.String(), "no config found") ||
		!strings.Contains(ta.errOut.String(), "run 'sbrt init'") {
		t.Errorf("stderr: %s", ta.errOut)
	}
}

func TestFlagsOnly(t *testing.T) {
	ta := newTestApp(t)
	code := ta.main([]string{"--dry-run", "-w", ".", "-e", "PATH", "-e", "CI=1", "-a", "example.com:443", "--", "true"})
	if code != 0 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	out := ta.out.String()
	for _, want := range []string{
		"write  " + ta.proj, "env: CI HOME PATH TMPDIR", "allow example.com:443",
		"--bind " + ta.proj + " " + ta.proj, "-- true", "(empty, read-only)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "SECRET") || strings.Contains(out, "/bin\n") {
		t.Errorf("env values or unlisted vars leaked:\n%s", out)
	}
}

func TestNoCommand(t *testing.T) {
	ta := newTestApp(t)
	if code := ta.main([]string{"-w", "."}); code != exitSetup {
		t.Errorf("exit %d", code)
	}
	if !strings.Contains(ta.errOut.String(), "no command given") {
		t.Errorf("stderr: %s", ta.errOut)
	}
}

type fakeSandbox struct {
	policy  *policy.Policy
	ro      sandbox.RunOptions
	trust   []string
	records string
	code    int
	err     error
}

func (f *fakeSandbox) Run(ctx context.Context, p *policy.Policy, ro sandbox.RunOptions) (int, error) {
	f.policy = p
	f.ro = ro
	if ro.Trace != nil {
		ro.Trace(strings.NewReader(f.records))
	}
	if ro.Trust.Bundle != "" {
		for _, path := range []string{ro.Trust.Cert, ro.Trust.Bundle} {
			b, err := os.ReadFile(path)
			if err != nil {
				return 0, err
			}
			f.trust = append(f.trust, string(b))
		}
	}
	return f.code, f.err
}

func TestRunUsesSandbox(t *testing.T) {
	ta := newTestApp(t)
	fake := &fakeSandbox{code: 7}
	ta.sandbox = func() (sandbox.Sandbox, error) { return fake, nil }
	if code := ta.main([]string{"-w", ".", "--", "make", "test"}); code != 7 {
		t.Errorf("exit %d, want the command's 7", code)
	}
	if fake.policy == nil || len(fake.policy.Command) != 2 || fake.policy.Command[0] != "make" {
		t.Errorf("policy: %+v", fake.policy)
	}

	fake.err = errors.New("boom")
	if code := ta.main([]string{"-w", ".", "true"}); code != exitSetup {
		t.Errorf("sandbox error: exit %d", code)
	}

	ta.sandbox = func() (sandbox.Sandbox, error) { return nil, errors.New("bwrap not found") }
	if code := ta.main([]string{"-w", ".", "true"}); code != exitSetup ||
		!strings.Contains(ta.errOut.String(), "bwrap not found") {
		t.Errorf("preflight error: exit %d: %s", code, ta.errOut)
	}
}

func TestInit(t *testing.T) {
	ta := newTestApp(t)
	if code := ta.main([]string{"init"}); code != 0 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	global := filepath.Join(ta.home, ".sbrt", "sbrt.hcl")
	fi, err := os.Stat(filepath.Dir(global))
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("~/.sbrt mode: %v %v", fi, err)
	}

	if code := ta.main([]string{"init"}); code != exitSetup {
		t.Errorf("second init should refuse: exit %d", code)
	}
	if !strings.Contains(ta.errOut.String(), "--force") {
		t.Errorf("stderr: %s", ta.errOut)
	}
	if code := ta.main([]string{"init", "--force"}); code != 0 {
		t.Errorf("init --force: exit %d", code)
	}

	ta.out.Reset()
	if code := ta.main([]string{"init", "-o", "-"}); code != 0 || !strings.Contains(ta.out.String(), "version = 1") {
		t.Errorf("init -o -: exit %d\n%s", code, ta.out)
	}

	ta.out.Reset()
	if code := ta.main([]string{"--dry-run"}); code != 0 {
		t.Fatalf("dry-run after init: exit %d: %s", code, ta.errOut)
	}
	out := ta.out.String()
	for _, want := range []string{"read   " + ta.home, "write  " + ta.proj, "mask   " + filepath.Join(ta.home, ".sbrt")} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestConfigSelection(t *testing.T) {
	ta := newTestApp(t)
	global := filepath.Join(ta.home, ".sbrt", "sbrt.hcl")
	proj := filepath.Join(ta.proj, "sbrt.hcl")
	extra := filepath.Join(ta.home, "extra.hcl")
	ta.write(t, global, `read = ["~"]
write = ["."]
env = ["CI=global"]`)
	ta.write(t, extra, `read = ["."]
env = ["CI=extra"]`)

	dry := func(args ...string) string {
		t.Helper()
		ta.out.Reset()
		ta.errOut.Reset()
		if code := ta.main(append([]string{"--dry-run"}, args...)); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, ta.errOut)
		}
		return ta.out.String()
	}

	out := dry()
	if !strings.Contains(out, "config file: "+global) || !strings.Contains(out, "read   "+ta.home) {
		t.Errorf("global only:\n%s", out)
	}

	ta.write(t, proj, `write = ["/"]`)
	out = dry()
	if !strings.Contains(out, "config file: "+global) || strings.Contains(out, proj) {
		t.Errorf("./sbrt.hcl must be ignored:\n%s", out)
	}

	ta.write(t, filepath.Join(ta.proj, "out", "x"), "")
	out = dry("-c", extra, "-w", "out", "-e", "CI=flag")
	if !strings.Contains(out, "config file: "+extra) || !strings.Contains(out, "read   "+ta.proj) ||
		!strings.Contains(out, "write  "+filepath.Join(ta.proj, "out")) || strings.Contains(out, global) {
		t.Errorf("--config replaces the global file, flags add on top:\n%s", out)
	}

	if code := ta.main([]string{"--dry-run", "-c", extra, "-c", global}); code != exitSetup ||
		!strings.Contains(ta.errOut.String(), "only one config file") {
		t.Errorf("second -c: exit %d: %s", code, ta.errOut)
	}

	ta.write(t, extra, `version = 9`)
	if code := ta.main([]string{"--dry-run", "-c", extra}); code != exitSetup ||
		!strings.Contains(ta.errOut.String(), "needs a newer sbrt") {
		t.Errorf("exit %d: %s", code, ta.errOut)
	}
}

func TestEnvFlagBeatsFile(t *testing.T) {
	ta := newTestApp(t)
	ta.write(t, filepath.Join(ta.home, ".sbrt", "sbrt.hcl"), `write = ["."]
env = ["CI=file"]`)
	fake := &fakeSandbox{}
	ta.sandbox = func() (sandbox.Sandbox, error) { return fake, nil }
	if code := ta.main([]string{"-e", "CI=flag", "true"}); code != 0 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	found := false
	for _, kv := range fake.policy.Env {
		if kv == "CI=flag" {
			found = true
		}
	}
	if !found {
		t.Errorf("env: %v", fake.policy.Env)
	}
}

func TestInitRefusesOverwrite(t *testing.T) {
	ta := newTestApp(t)
	global := filepath.Join(ta.home, ".sbrt", "sbrt.hcl")
	other := filepath.Join(ta.proj, "agent.hcl")
	for _, c := range []struct {
		path string
		args []string
	}{
		{global, []string{"init"}},
		{other, []string{"init", "-o", "agent.hcl"}},
	} {
		ta.write(t, c.path, "mine\n")
		ta.errOut.Reset()
		if code := ta.main(c.args); code != exitSetup {
			t.Errorf("%v: exit %d, want %d", c.args, code, exitSetup)
		}
		if !strings.Contains(ta.errOut.String(), c.path+" already exists; use --force") {
			t.Errorf("%v: stderr %q", c.args, ta.errOut)
		}
		if b, _ := os.ReadFile(c.path); string(b) != "mine\n" {
			t.Errorf("%v: refused init changed the file: %q", c.args, b)
		}

		if code := ta.main(append(c.args, "--force")); code != 0 {
			t.Fatalf("%v --force: exit %d: %s", c.args, code, ta.errOut)
		}
		b, _ := os.ReadFile(c.path)
		if _, err := config.Parse(b, c.path); err != nil || strings.Contains(string(b), "mine") {
			t.Errorf("%v --force should replace the file with the template: %v\n%s", c.args, err, b)
		}
	}

	if code := ta.main([]string{"init", "extra"}); code != exitSetup ||
		!strings.Contains(ta.errOut.String(), `unexpected argument "extra"`) {
		t.Errorf("unexpected argument: exit %d: %s", code, ta.errOut)
	}
}

func TestInitStdoutRoundTrips(t *testing.T) {
	ta := newTestApp(t)
	if code := ta.main([]string{"init", "-o", "-"}); code != 0 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	cfg, err := config.Parse([]byte(ta.out.String()), "stdout")
	if err != nil {
		t.Fatalf("init -o - output does not parse: %v", err)
	}
	if len(cfg.Write) == 0 || cfg.Write[0].Value != "." || len(cfg.Allow) == 0 {
		t.Errorf("write: %+v, allow: %+v", cfg.Write, cfg.Allow)
	}
	if _, err := os.Stat(filepath.Join(ta.home, ".sbrt")); err == nil {
		t.Error("init -o - must not create ~/.sbrt")
	}
}

func TestNoConfigNeverStartsSandbox(t *testing.T) {
	for _, args := range [][]string{
		{"--", "true"},
		{"-e", "PATH", "-a", "example.com", "-x", "evil.com", "--", "true"},
		{"-d", "~/.ssh", "--", "true"},
	} {
		ta := newTestApp(t)
		fake := &fakeSandbox{}
		started := false
		ta.sandbox = func() (sandbox.Sandbox, error) { started = true; return fake, nil }
		if code := ta.main(args); code != exitSetup {
			t.Errorf("%v: exit %d, want %d", args, code, exitSetup)
		}
		want := "no config found at " + filepath.Join(ta.home, ".sbrt", "sbrt.hcl") + "; run 'sbrt init'"
		if !strings.Contains(ta.errOut.String(), want) {
			t.Errorf("%v: stderr %q, want %q", args, ta.errOut, want)
		}
		if started || fake.policy != nil {
			t.Errorf("%v: the sandbox must not be started without a config", args)
		}
	}
}

func TestMissingConfigFlag(t *testing.T) {
	ta := newTestApp(t)
	missing := filepath.Join(ta.proj, "nope.hcl")
	if code := ta.main([]string{"--dry-run", "-c", missing, "-w", "."}); code != exitSetup {
		t.Errorf("exit %d, want %d", code, exitSetup)
	}
	if !strings.Contains(ta.errOut.String(), missing) || strings.Contains(ta.errOut.String(), "no config found") {
		t.Errorf("a missing --config file is its own error: %s", ta.errOut)
	}
}

func TestFlagsOnlyExactly(t *testing.T) {
	ta := newTestApp(t)
	ta.write(t, filepath.Join(ta.proj, "docs", "x"), "")
	ta.write(t, filepath.Join(ta.proj, ".env"), "")
	fake := &fakeSandbox{}
	ta.sandbox = func() (sandbox.Sandbox, error) { return fake, nil }
	args := []string{
		"-w", ".", "-r", "docs", "-d", ".env", "-r", "/nonexistent",
		"-e", "PATH", "-e", "CI=1", "-a", "example.com:443", "-x", "bad.example.com",
		"--", "make",
	}
	if code := ta.main(args); code != 0 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	p := fake.policy

	type rule struct {
		path   string
		access policy.Access
	}
	var got []rule
	for _, r := range p.Rules {
		got = append(got, rule{r.Path, r.Access})
	}
	want := []rule{
		{ta.proj, policy.Write},
		{filepath.Join(ta.proj, ".env"), policy.Deny},
		{filepath.Join(ta.proj, "docs"), policy.Read},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("rules:\n got  %v\n want %v", got, want)
	}
	if len(p.Skipped) != 1 || p.Skipped[0].Path != "/nonexistent" || p.Skipped[0].Origin != "flag -r" {
		t.Errorf("skipped: %+v", p.Skipped)
	}
	if len(p.Masks) != 0 {
		t.Errorf("no config file and no ~/.sbrt, so nothing to mask: %+v", p.Masks)
	}
	if fmt.Sprint(p.Placeholders) != fmt.Sprint([]string{ta.home}) {
		t.Errorf("home isn't granted, so it gets an empty placeholder: %v", p.Placeholders)
	}

	var allow, deny []string
	for _, a := range p.Allow {
		allow = append(allow, a.Raw)
	}
	for _, d := range p.Deny {
		deny = append(deny, d.Raw)
	}
	if fmt.Sprint(allow) != "[example.com:443]" || fmt.Sprint(deny) != "[bad.example.com]" {
		t.Errorf("network: allow %v deny %v", allow, deny)
	}
	wantEnv := []string{"CI=1", "HOME=" + ta.home, "PATH=/bin", "TMPDIR=/tmp"}
	if fmt.Sprint(p.Env) != fmt.Sprint(wantEnv) {
		t.Errorf("env:\n got  %v\n want %v", p.Env, wantEnv)
	}
	if fmt.Sprint(p.Command) != "[make]" {
		t.Errorf("command: %v", p.Command)
	}

	ta.out.Reset()
	if code := ta.main(append([]string{"--dry-run"}, args...)); code != 0 {
		t.Fatalf("dry-run: exit %d: %s", code, ta.errOut)
	}
	if !strings.Contains(ta.out.String(), "config file: (none; flags only)") {
		t.Errorf("dry-run should say no config file was used:\n%s", ta.out)
	}
}

func runPolicy(t *testing.T, ta *testApp, args ...string) *policy.Policy {
	t.Helper()
	fake := &fakeSandbox{}
	ta.sandbox = func() (sandbox.Sandbox, error) { return fake, nil }
	ta.errOut.Reset()
	if code := ta.main(append(args, "--", "true")); code != 0 {
		t.Fatalf("%v: exit %d: %s", args, code, ta.errOut)
	}
	return fake.policy
}

func ruleMap(p *policy.Policy) map[string]policy.Access {
	m := map[string]policy.Access{}
	for _, r := range p.Rules {
		m[r.Path] = r.Access
	}
	return m
}

func TestConfigOnlyChosenFileIsRead(t *testing.T) {
	ta := newTestApp(t)
	global := filepath.Join(ta.home, ".sbrt", "sbrt.hcl")
	extra := filepath.Join(ta.proj, "agent.hcl")
	ta.write(t, global, "this is { not hcl")
	ta.write(t, filepath.Join(ta.proj, "sbrt.hcl"), "neither is this [")
	ta.write(t, extra, `write = ["."]`)

	p := runPolicy(t, ta, "--config", extra)
	if got := ruleMap(p); len(got) != 1 || got[ta.proj] != policy.Write {
		t.Errorf("rules: %v", got)
	}

	ta.errOut.Reset()
	if code := ta.main([]string{"--", "true"}); code != exitSetup || !strings.Contains(ta.errOut.String(), global) {
		t.Errorf("a broken global config is an error naming it: exit %d: %s", code, ta.errOut)
	}
}

func TestConfigFlagSpellings(t *testing.T) {
	ta := newTestApp(t)
	ta.write(t, filepath.Join(ta.proj, "agent.hcl"), `write = ["."]`)
	ta.write(t, filepath.Join(ta.proj, "sub", "other.hcl"), `read = ["."]`)

	for _, args := range [][]string{
		{"-c", "agent.hcl"},
		{"--config", "agent.hcl"},
		{"--config=agent.hcl"},
		{"-c=" + filepath.Join(ta.proj, "agent.hcl")},
	} {
		p := runPolicy(t, ta, args...)
		if got := ruleMap(p); got[ta.proj] != policy.Write {
			t.Errorf("%v: rules %v", args, got)
		}
	}

	for _, args := range [][]string{
		{"-c", "agent.hcl", "--config", "sub/other.hcl"},
		{"--config=agent.hcl", "-c", "agent.hcl"},
	} {
		ta.errOut.Reset()
		if code := ta.main(append(args, "--", "true")); code != exitSetup ||
			!strings.Contains(ta.errOut.String(), "only one config file") {
			t.Errorf("%v: exit %d: %s", args, code, ta.errOut)
		}
	}

	ta.errOut.Reset()
	if code := ta.main([]string{"-c", "sub", "--", "true"}); code != exitSetup ||
		!strings.Contains(ta.errOut.String(), filepath.Join(ta.proj, "sub")) {
		t.Errorf("a directory as --config: exit %d: %s", code, ta.errOut)
	}
}

func TestConfigFlagsCombineWithFile(t *testing.T) {
	ta := newTestApp(t)
	ta.write(t, filepath.Join(ta.proj, "src", "x"), "")
	ta.write(t, filepath.Join(ta.proj, "docs", "x"), "")
	extra := filepath.Join(ta.proj, "agent.hcl")
	ta.write(t, extra, `read = ["~"]
write = [".", "docs"]
env = ["CI=file"]
network {
  allow = ["*.example.com"]
}`)

	p := runPolicy(t, ta, "-c", extra, "-d", "src", "-r", "docs", "-a", "api.other.org:443", "-x", "bad.example.com", "-e", "X=1")
	got := ruleMap(p)
	want := map[string]policy.Access{
		ta.home:                        policy.Read,
		ta.proj:                        policy.Write,
		filepath.Join(ta.proj, "src"):  policy.Deny,
		filepath.Join(ta.proj, "docs"): policy.Read,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("rules:\n got  %v\n want %v", got, want)
	}

	var allow, deny []string
	for _, a := range p.Allow {
		allow = append(allow, a.Raw)
	}
	for _, d := range p.Deny {
		deny = append(deny, d.Raw)
	}
	if fmt.Sprint(allow) != "[*.example.com api.other.org:443]" || fmt.Sprint(deny) != "[bad.example.com]" {
		t.Errorf("network: allow %v deny %v", allow, deny)
	}
	env := strings.Join(p.Env, " ")
	if !strings.Contains(env, "CI=file") || !strings.Contains(env, "X=1") {
		t.Errorf("env: %v", p.Env)
	}

	var masks []string
	for _, m := range p.Masks {
		masks = append(masks, m.Path)
	}
	if fmt.Sprint(masks) != fmt.Sprint([]string{filepath.Join(ta.home, ".sbrt"), extra}) {
		t.Errorf("~/.sbrt (always created) and the chosen file should be masked, nothing else: %v", masks)
	}
}

func TestEnvReservedFlag(t *testing.T) {
	ta := newTestApp(t)
	if code := ta.main([]string{"-w", ".", "-e", "HTTPS_PROXY=http://elsewhere", "--", "true"}); code != exitSetup {
		t.Errorf("exit %d, want %d", code, exitSetup)
	}
	if !strings.Contains(ta.errOut.String(), "flag -e: HTTPS_PROXY is set by sbrt") {
		t.Errorf("stderr: %s", ta.errOut)
	}
}

func TestEnvFileSetBeatsFlagPass(t *testing.T) {
	ta := newTestApp(t)
	ta.environ = append(ta.environ, "CI=host")
	ta.write(t, filepath.Join(ta.home, ".sbrt", "sbrt.hcl"), `write = ["."]
env = ["CI=file"]`)
	p := runPolicy(t, ta, "-e", "CI")
	if got := strings.Join(p.Env, " "); !strings.Contains(got, "CI=file") || strings.Contains(got, "CI=host") {
		t.Errorf("a set in the file beats a pass-through flag: %v", p.Env)
	}
}

func TestEnvValuesNotInDryRun(t *testing.T) {
	ta := newTestApp(t)
	ta.environ = append(ta.environ, "TOKEN=hunter2")
	if code := ta.main([]string{"--dry-run", "-w", ".", "-e", "TOKEN", "-e", "API_KEY=sk-secret-value"}); code != 0 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	out := ta.out.String()
	if strings.Contains(out, "hunter2") || strings.Contains(out, "sk-secret-value") {
		t.Errorf("dry-run printed an env value:\n%s", out)
	}
	if !strings.Contains(out, "env: API_KEY HOME TMPDIR TOKEN") || !strings.Contains(out, "--setenv TOKEN '…'") {
		t.Errorf("dry-run should list names only:\n%s", out)
	}
}

func TestEnvProxyVarsAreReserved(t *testing.T) {
	for _, kv := range sandbox.ProxyEnv() {
		name, _, _ := strings.Cut(kv, "=")
		if _, _, err := policy.ResolveEnv([]config.Entry{{Value: name, Origin: "test"}}, nil, "/h"); err == nil {
			t.Errorf("sbrt sets %s for the proxy, so env must not be able to name it", name)
		}
	}
}

func TestRunInspectWritesTrust(t *testing.T) {
	ta := newTestApp(t)
	roots := filepath.Join(ta.proj, "roots.pem")
	ta.write(t, roots, "HOST ROOTS")
	ta.environ = append(ta.environ, "SSL_CERT_FILE="+roots)
	fake := &fakeSandbox{}
	ta.sandbox = func() (sandbox.Sandbox, error) { return fake, nil }

	if code := ta.main([]string{"-w", ".", "-a", "example.com:443", "true"}); code != 0 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	if !fake.policy.Inspect || len(fake.trust) != 2 {
		t.Fatalf("inspect %v, trust files %d", fake.policy.Inspect, len(fake.trust))
	}
	cert, bundle := fake.trust[0], fake.trust[1]
	if !strings.HasPrefix(cert, "-----BEGIN CERTIFICATE-----") || bundle != "HOST ROOTS\n"+cert {
		t.Errorf("cert %q\nbundle %q", cert, bundle)
	}
	if _, err := os.Stat(fake.ro.Trust.Cert); !os.IsNotExist(err) {
		t.Errorf("trust files outlive the run: %v", err)
	}

	fake.trust = nil
	if code := ta.main([]string{"-w", ".", "true"}); code != 0 || fake.ro.Trust.Bundle != "" {
		t.Errorf("no allow entries: exit %d, trust %+v", code, fake.ro.Trust)
	}
}

func traceRecords(t *testing.T, path string) []jsonlog.Event {
	t.Helper()
	events, err := jsonlog.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func TestTraceByDefault(t *testing.T) {
	ta := newTestApp(t)
	ta.now = func() time.Time { return time.Date(2026, 11, 30, 14, 25, 1, 0, time.Local) }
	fake := &fakeSandbox{code: 3, records: `{"kind":"proc","pid":2,"ppid":1,"syscall":"execve","event":"exec","path":"/bin/x"}
{"kind":"file","pid":2,"syscall":"openat","path":"/etc/shadow"}
`}
	ta.sandbox = func() (sandbox.Sandbox, error) { return fake, nil }

	if code := ta.main([]string{"-w", ".", "-a", "example.com:443", "--", "make", "x"}); code != 3 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	if !fake.ro.TraceFiles || !fake.ro.TraceProcs || !fake.policy.Inspect {
		t.Errorf("tracing not on by default: %+v inspect %v", fake.ro, fake.policy.Inspect)
	}
	dir := filepath.Join(ta.home, ".sbrt", "trace")
	path := filepath.Join(dir, fmt.Sprintf("20261130-142501-%d.jsonl", os.Getpid()))
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("trace dir: %v %v", fi, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("trace file: %v %v", fi, err)
	}
	if target, err := os.Readlink(filepath.Join(dir, "latest")); err != nil || target != filepath.Base(path) {
		t.Errorf("latest -> %q, %v", target, err)
	}
	recs := traceRecords(t, path)
	var names []string
	for _, r := range recs {
		names = append(names, r.Name)
	}
	if got := strings.Join(names, " "); got != "sbrt.run.start sbrt.proc.exec sbrt.file sbrt.run.end" {
		t.Errorf("records: %s", got)
	}
	start := recs[0].Attrs
	if fmt.Sprint(start["process.command_args"]) != "[sbrt -w . -a example.com:443 -- make x]" ||
		start["process.working_directory"] != ta.proj {
		t.Errorf("start: %v", start)
	}
	if start["sbrt.trace.version"] != int64(jsonlog.Version) || start["service.name"] != "sbrt" ||
		start["sbrt.host_pid"] != int64(os.Getpid()) || len(fmt.Sprint(start["service.instance.id"])) != 32 {
		t.Errorf("run details: %v", start)
	}
	if recs[3].Attrs["process.exit.code"] != int64(3) {
		t.Errorf("end: %v", recs[3].Attrs)
	}
	if ta.errOut.String() != "" {
		t.Errorf("summaries without -v: %s", ta.errOut)
	}

	ta.now = func() time.Time { return time.Date(2026, 11, 30, 14, 26, 0, 0, time.Local) }
	ta.main([]string{"-v", "-w", ".", "true"})
	path = filepath.Join(dir, fmt.Sprintf("20261130-142600-%d.jsonl", os.Getpid()))
	if target, err := os.Readlink(filepath.Join(dir, "latest")); err != nil || target != filepath.Base(path) {
		t.Errorf("latest after a second run -> %q, %v", target, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Errorf("want two traces and latest: %v", entries)
	}
	for _, want := range []string{"ran 1 process", "1 path outside your grants: /etc/shadow", "sbrt: trace in " + path} {
		if !strings.Contains(ta.errOut.String(), want) {
			t.Errorf("-v: missing %q in %s", want, ta.errOut)
		}
	}
}

func TestNoTrace(t *testing.T) {
	ta := newTestApp(t)
	fake := &fakeSandbox{}
	ta.sandbox = func() (sandbox.Sandbox, error) { return fake, nil }
	ta.checkTrace = func() error { return errors.New("no seccomp") }

	if code := ta.main([]string{"--no-trace", "-w", ".", "-a", "example.com:443", "true"}); code != 0 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	if fake.ro.Trace != nil || fake.ro.TraceFiles || fake.ro.TraceProcs || fake.policy.Inspect || fake.ro.Trust.Cert != "" {
		t.Errorf("--no-trace still traces: %+v inspect %v", fake.ro, fake.policy.Inspect)
	}
	if _, err := os.Stat(filepath.Join(ta.home, ".sbrt", "trace")); !os.IsNotExist(err) {
		t.Errorf("trace dir created: %v", err)
	}
}

func TestTraceFile(t *testing.T) {
	ta := newTestApp(t)
	fake := &fakeSandbox{}
	ta.sandbox = func() (sandbox.Sandbox, error) { return fake, nil }
	ta.write(t, filepath.Join(ta.proj, "t.jsonl"), "old contents\n")

	if code := ta.main([]string{"--trace-file", "t.jsonl", "-w", ".", "true"}); code != 0 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	if recs := traceRecords(t, filepath.Join(ta.proj, "t.jsonl")); len(recs) != 2 || recs[0].Name != "sbrt.run.start" {
		t.Errorf("records: %v", recs)
	}
	if _, err := os.Stat(filepath.Join(ta.home, ".sbrt", "trace")); !os.IsNotExist(err) {
		t.Errorf("default trace dir created: %v", err)
	}

	if code := ta.main([]string{"--trace-file", "t.jsonl", "--no-trace", "-w", ".", "true"}); code != exitSetup ||
		!strings.Contains(ta.errOut.String(), "--trace-file and --no-trace") {
		t.Errorf("exit %d: %s", code, ta.errOut)
	}
}

func TestTraceUnsupported(t *testing.T) {
	ta := newTestApp(t)
	fake := &fakeSandbox{}
	ta.sandbox = func() (sandbox.Sandbox, error) { return fake, nil }
	ta.checkTrace = func() error { return errors.New("tracing needs Linux 5.5 or newer; use --no-trace") }

	if code := ta.main([]string{"-w", ".", "true"}); code != exitSetup ||
		!strings.Contains(ta.errOut.String(), "use --no-trace") {
		t.Errorf("exit %d: %s", code, ta.errOut)
	}
	if fake.policy != nil {
		t.Error("ran the command without tracing")
	}
	if _, err := os.Stat(filepath.Join(ta.home, ".sbrt", "trace")); !os.IsNotExist(err) {
		t.Errorf("trace dir created: %v", err)
	}
}

func TestDryRunTrace(t *testing.T) {
	ta := newTestApp(t)
	code := ta.main([]string{"--dry-run", "-w", ".", "-a", "example.com:443", "--passthrough-net", "pinned.com",
		"--", "true"})
	if code != 0 {
		t.Fatalf("exit %d: %s", code, ta.errOut)
	}
	out := ta.out.String()
	for _, want := range []string{"passthrough pinned.com", "\ntrace:\n",
		"file   " + filepath.Join(ta.home, ".sbrt", "trace", "<time>-<pid>.jsonl"),
		"bodies up to 131072 bytes", "ca     /run/sbrt/ca.pem",
		"env    SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "--ro-bind", "/run/sbrt/ca-bundle.pem"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(ta.home, ".sbrt", "trace")); err == nil {
		t.Error("--dry-run created the trace dir")
	}

	ta.out.Reset()
	if code := ta.main([]string{"--dry-run", "-w", ".", "--trace-file", "t.jsonl", "--", "true"}); code != 0 ||
		!strings.Contains(ta.out.String(), "file   "+filepath.Join(ta.proj, "t.jsonl")) ||
		!strings.Contains(ta.out.String(), "tls    (off: no network access is allowed)") {
		t.Errorf("exit %d:\n%s", code, ta.out)
	}

	ta.out.Reset()
	if code := ta.main([]string{"--dry-run", "-w", ".", "-a", "example.com:443", "--no-trace", "--", "true"}); code != 0 ||
		!strings.Contains(ta.out.String(), "\ntrace: off\n") || strings.Contains(ta.out.String(), "ca-bundle.pem") {
		t.Errorf("exit %d:\n%s", code, ta.out)
	}
}
