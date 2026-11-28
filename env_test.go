package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/config"
	"github.com/leftmike/sbrt/policy"
	"github.com/leftmike/sbrt/sandbox"
)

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
