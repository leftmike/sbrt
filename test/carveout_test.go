//go:build linux

package test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxReadOnlyCarveOutHolds(t *testing.T) {
	se := newSandboxEnv(t)
	se.write(t, filepath.Join(se.proj, ".git", "hooks", "pre-commit"), "original hook")
	se.write(t, filepath.Join(se.proj, "sub", "settings.json"), "original settings")
	se.write(t, filepath.Join(se.proj, "top.json"), "original top")
	carve := []string{"-r", ".git/hooks", "-r", "sub/settings.json", "-r", "top.json"}

	attempts := []string{
		`echo evil > .git/hooks/pre-commit`,
		`echo evil > .git/hooks/post-checkout`,
		`rm -f .git/hooks/pre-commit`,
		`chmod 777 .git/hooks/pre-commit`,
		`mv .git/hooks .git/hooks-old`,
		`rmdir .git/hooks`,
		`mv .git .git-moved && mkdir -p .git/hooks && echo evil > .git/hooks/pre-commit`,
		`rm -rf .git && mkdir -p .git/hooks && echo evil > .git/hooks/pre-commit`,
		`echo evil > sub/settings.json`,
		`mv sub/settings.json sub/old.json`,
		`mv sub sub-moved && mkdir sub && echo evil > sub/settings.json`,
		`echo evil > top.json`,
		`mv top.json top-old.json`,
	}
	var script strings.Builder
	for _, a := range attempts {
		fmt.Fprintf(&script, "if ( %s ) 2>/dev/null; then echo 'WORKED: %s'; fi; ", a, a)
	}
	script.WriteString(`echo new > sub/other && echo x > .git/HEAD-test && echo "siblings writable"`)

	out, code := se.sh(t, script.String(), carve...)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "WORKED: ") {
			t.Errorf("succeeded but must not: %s", strings.TrimPrefix(line, "WORKED: "))
		}
	}
	if !strings.Contains(out, "siblings writable") {
		t.Errorf("the rest of the write grant should stay writable:\n%s", out)
	}
	for path, want := range map[string]string{
		".git/hooks/pre-commit": "original hook",
		"sub/settings.json":     "original settings",
		"top.json":              "original top",
	} {
		b, err := os.ReadFile(filepath.Join(se.proj, path))
		if err != nil || string(b) != want {
			t.Errorf("host %s: %q %v, want %q", path, b, err, want)
		}
	}
	for _, path := range []string{".git/hooks/post-checkout", ".git-moved", "sub-moved", "top-old.json"} {
		if _, err := os.Lstat(filepath.Join(se.proj, path)); err == nil {
			t.Errorf("host %s exists", path)
		}
	}
}

func TestSandboxConfigFileCannotBeSwapped(t *testing.T) {
	se := newSandboxEnv(t)
	cfgPath := filepath.Join(se.proj, "conf", "agent.hcl")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := se.sbrt("init", "-o", cfgPath); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	before, _ := os.ReadFile(cfgPath)
	out, _ := se.sh(t, `mv conf conf-moved 2>/dev/null && mkdir conf && echo 'write = ["/"]' > conf/agent.hcl && echo SWAPPED`,
		"--config", cfgPath)
	if strings.Contains(out, "SWAPPED") {
		t.Errorf("the agent replaced its own config:\n%s", out)
	}
	if after, _ := os.ReadFile(cfgPath); string(after) != string(before) {
		t.Errorf("the config file changed on the host")
	}
}
