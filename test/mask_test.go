//go:build linux

package test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runAttempts(t *testing.T, se *sandboxEnv, attempts []string, flags ...string) string {
	t.Helper()
	var script strings.Builder
	for _, a := range attempts {
		fmt.Fprintf(&script, "if ( %s ) 2>/dev/null; then echo 'WORKED: %s'; fi; ", a, a)
	}
	script.WriteString("echo done")
	out, code := se.sh(t, script.String(), flags...)
	if code != 0 || !strings.Contains(out, "done") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "WORKED: ") {
			t.Errorf("succeeded but must not: %s", strings.TrimPrefix(line, "WORKED: "))
		}
	}
	return out
}

func TestSandboxGlobalConfigMasked(t *testing.T) {
	se := newSandboxEnv(t)
	global := filepath.Join(se.home, ".sbrt", "sbrt.hcl")
	before, _ := os.ReadFile(global)
	if err := os.Symlink(global, filepath.Join(se.proj, "planted.hcl")); err != nil {
		t.Fatal(err)
	}
	runAttempts(t, se, []string{
		`cat ~/.sbrt/sbrt.hcl | grep -q version`,
		`cat ./planted.hcl | grep -q version`,
		`[ -n "$(ls -A ~/.sbrt)" ]`,
		`ls ~/.sbrt/run/*/proxy.sock`,
		`echo x > ~/.sbrt/sbrt.hcl`,
		`echo x > ~/.sbrt/new`,
		`mv ~/.sbrt ~/.sbrt-old`,
		`rm -rf ~/.sbrt`,
	}, "-a", "example.com:443")
	if after, _ := os.ReadFile(global); string(after) != string(before) {
		t.Error("the global config changed on the host")
	}
}

func TestSandboxSbrtDirMaskedEvenIfMissing(t *testing.T) {
	se := newSandboxEnv(t)
	cfg := filepath.Join(filepath.Dir(se.home), "agent.hcl")
	b, err := os.ReadFile(filepath.Join(se.home, ".sbrt", "sbrt.hcl"))
	if err != nil {
		t.Fatal(err)
	}
	se.write(t, cfg, strings.Replace(string(b), "  \"~\",\n", "", 1))
	if err := os.RemoveAll(filepath.Join(se.home, ".sbrt")); err != nil {
		t.Fatal(err)
	}

	runAttempts(t, se, []string{
		`[ -n "$(ls -A ~/.sbrt)" ]`,
		`mkdir -p ~/.sbrt && echo 'write = ["/"]' > ~/.sbrt/sbrt.hcl`,
		`mv ~/.sbrt ~/.sbrt-old && mkdir ~/.sbrt && echo 'write = ["/"]' > ~/.sbrt/sbrt.hcl`,
	}, "--config", cfg, "-w", "~", "-a", "example.com:443")
	if _, err := os.Stat(filepath.Join(se.home, ".sbrt", "sbrt.hcl")); err == nil {
		t.Error("the sandbox planted a global config for later runs")
	}
	if _, err := os.Stat(filepath.Join(se.home, ".sbrt-old")); err == nil {
		t.Error("the sandbox renamed ~/.sbrt")
	}
}

func TestSandboxConfigMaskedUnderEveryName(t *testing.T) {
	se := newSandboxEnv(t)
	real := filepath.Join(se.home, "configs", "agent.hcl")
	if err := os.MkdirAll(filepath.Dir(real), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := se.sbrt("init", "-o", real); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	link := filepath.Join(se.proj, "link.hcl")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []string{real, link} {
		runAttempts(t, se, []string{
			`cat ` + real + ` | grep -q version`,
			`cat ` + link + ` | grep -q version`,
			`echo x > ` + real,
		}, "--config", cfg)
	}
}
