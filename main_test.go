package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/policy"
	"github.com/leftmike/sbrt/sandbox"
	"github.com/leftmike/sbrt/trust"
)

type testApp struct {
	*app
	out, errOut *strings.Builder
	proj        string
}

func newTestApp(t *testing.T, tty bool, stdin string) *testApp {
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
			stdin:   strings.NewReader(stdin),
			stdout:  out,
			stderr:  errOut,
			isTTY:   func() bool { return tty },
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
	ta := newTestApp(t, false, "")
	if code := ta.main([]string{"--dry-run", "--", "true"}); code != exitSetup {
		t.Errorf("exit %d", code)
	}
	if !strings.Contains(ta.errOut.String(), "no config found") ||
		!strings.Contains(ta.errOut.String(), "run 'sbrt init'") {
		t.Errorf("stderr: %s", ta.errOut)
	}
}

func TestFlagsOnly(t *testing.T) {
	ta := newTestApp(t, false, "")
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
	ta := newTestApp(t, false, "")
	if code := ta.main([]string{"-w", "."}); code != exitSetup {
		t.Errorf("exit %d", code)
	}
	if !strings.Contains(ta.errOut.String(), "no command given") {
		t.Errorf("stderr: %s", ta.errOut)
	}
}

type fakeSandbox struct {
	policy *policy.Policy
	code   int
	err    error
}

func (f *fakeSandbox) Run(ctx context.Context, p *policy.Policy, px sandbox.ProxyEndpoint) (int, error) {
	f.policy = p
	return f.code, f.err
}

func TestRunUsesSandbox(t *testing.T) {
	ta := newTestApp(t, false, "")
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
	ta := newTestApp(t, false, "")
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

func TestProjectTrust(t *testing.T) {
	projFile := func(ta *testApp) string { return filepath.Join(ta.proj, "sbrt.hcl") }

	t.Run("no tty is an error", func(t *testing.T) {
		ta := newTestApp(t, false, "")
		ta.write(t, projFile(ta), `write = ["."]`)
		if code := ta.main([]string{"--dry-run"}); code != exitSetup {
			t.Errorf("exit %d", code)
		}
		if !strings.Contains(ta.errOut.String(), "sbrt trust") {
			t.Errorf("stderr: %s", ta.errOut)
		}
	})

	t.Run("decline runs nothing", func(t *testing.T) {
		ta := newTestApp(t, true, "n\n")
		ta.write(t, projFile(ta), "write = [\".\"]\nread = [\"/etc\"]\n")
		if code := ta.main([]string{"--dry-run"}); code != exitSetup {
			t.Errorf("exit %d", code)
		}
		if ta.out.Len() != 0 {
			t.Errorf("nothing should be printed to stdout: %s", ta.out)
		}
		if !strings.Contains(ta.errOut.String(), "! read  /etc") {
			t.Errorf("summary missing: %s", ta.errOut)
		}
	})

	t.Run("accept, then reuse, then change", func(t *testing.T) {
		ta := newTestApp(t, true, "y\n")
		ta.write(t, projFile(ta), `write = ["."]`)
		if code := ta.main([]string{"--dry-run"}); code != 0 {
			t.Fatalf("exit %d: %s", code, ta.errOut)
		}
		if !strings.Contains(ta.out.String(), "mask   "+projFile(ta)) {
			t.Errorf("project file should be masked:\n%s", ta.out)
		}

		ta.errOut.Reset()
		ta.stdin = strings.NewReader("")
		ta.isTTY = func() bool { return false }
		if code := ta.main([]string{"--dry-run"}); code != 0 {
			t.Fatalf("trusted file should load silently: exit %d: %s", code, ta.errOut)
		}

		ta.write(t, projFile(ta), "write = [\".\"]\nenv = [\"SECRET\"]\n")
		if code := ta.main([]string{"--dry-run"}); code != exitSetup {
			t.Errorf("changed file must be re-approved: exit %d", code)
		}

		ta.isTTY = func() bool { return true }
		ta.stdin = strings.NewReader("n\n")
		ta.errOut.Reset()
		ta.main([]string{"--dry-run"})
		if !strings.Contains(ta.errOut.String(), "has changed") ||
			!strings.Contains(ta.errOut.String(), `  + env = ["SECRET"]`) {
			t.Errorf("diff missing: %s", ta.errOut)
		}
	})

	t.Run("--config skips it", func(t *testing.T) {
		ta := newTestApp(t, false, "")
		ta.write(t, projFile(ta), `write = ["."]`)
		global := filepath.Join(ta.home, ".sbrt", "sbrt.hcl")
		ta.write(t, global, `read = ["."]`)
		if code := ta.main([]string{"--dry-run", "--config", global}); code != 0 {
			t.Fatalf("exit %d: %s", code, ta.errOut)
		}
		if !strings.Contains(ta.out.String(), "config file: "+global) {
			t.Errorf("out:\n%s", ta.out)
		}
	})

	t.Run("invalid file fails before prompting", func(t *testing.T) {
		ta := newTestApp(t, true, "y\n")
		ta.write(t, projFile(ta), `bogus = 1`)
		if code := ta.main([]string{"--dry-run"}); code != exitSetup {
			t.Errorf("exit %d", code)
		}
		if strings.Contains(ta.errOut.String(), "[y/N]") {
			t.Errorf("should not prompt: %s", ta.errOut)
		}
	})
}

func TestTrustCommands(t *testing.T) {
	ta := newTestApp(t, false, "")
	path := filepath.Join(ta.proj, "sbrt.hcl")
	ta.write(t, path, `write = ["."]`)

	if code := ta.main([]string{"trust"}); code != exitSetup {
		t.Errorf("trust without tty or --yes: exit %d", code)
	}
	if code := ta.main([]string{"trust", "--yes"}); code != 0 {
		t.Fatalf("trust --yes: exit %d: %s", code, ta.errOut)
	}
	store, err := trust.Load(ta.trustPath())
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := store.Check(path, []byte(`write = ["."]`)); st != trust.Trusted {
		t.Errorf("status %v", st)
	}
	if code := ta.main([]string{"trust", "--yes", "sbrt.hcl"}); code != 0 ||
		!strings.Contains(ta.out.String(), "already trusted") {
		t.Errorf("second trust: exit %d: %s", code, ta.out)
	}
	if code := ta.main([]string{"--dry-run"}); code != 0 {
		t.Errorf("run after trust: exit %d: %s", code, ta.errOut)
	}

	if code := ta.main([]string{"untrust"}); code != 0 {
		t.Errorf("untrust: exit %d: %s", code, ta.errOut)
	}
	if code := ta.main([]string{"untrust"}); code != exitSetup {
		t.Errorf("second untrust should fail: exit %d", code)
	}
	if code := ta.main([]string{"--dry-run"}); code != exitSetup {
		t.Errorf("run after untrust should need approval: exit %d", code)
	}
}

func TestConfigSelection(t *testing.T) {
	ta := newTestApp(t, true, "y\n")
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

	ta.write(t, proj, `write = ["."]`)
	out = dry()
	if !strings.Contains(out, "config file: "+proj) || strings.Contains(out, "read   "+ta.home) ||
		strings.Contains(out, "CI") {
		t.Errorf("the project file must replace the global one, not add to it:\n%s", out)
	}

	ta.write(t, filepath.Join(ta.proj, "out", "x"), "")
	out = dry("-c", extra, "-w", "out", "-e", "CI=flag")
	if !strings.Contains(out, "config file: "+extra) || !strings.Contains(out, "read   "+ta.proj) ||
		!strings.Contains(out, "write  "+filepath.Join(ta.proj, "out")) || strings.Contains(out, global) {
		t.Errorf("--config replaces both, flags add on top:\n%s", out)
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
	ta := newTestApp(t, false, "")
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
