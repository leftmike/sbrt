//go:build linux

package test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxProjectConfigProtected(t *testing.T) {
	se := newSandboxEnv(t)
	cfg := filepath.Join(se.proj, "agent.hcl")
	if out, err := se.sbrt("init", "-o", cfg); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	before, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}

	runAttempts(t, se, []string{
		`grep -q version agent.hcl`,
		`rm -f agent.hcl && [ ! -e agent.hcl ]`,
		`mv agent.hcl old.hcl`,
		`: > agent.hcl`,
		`chmod 666 agent.hcl`,
		`ln agent.hcl copy.hcl && grep -q version copy.hcl`,
		`cp /etc/hostname agent.hcl`,
		`echo 'write = ["/"]' > agent.hcl`,
	}, "--config", cfg)

	planted, code := se.sh(t, `echo 'write = ["/"]' > sbrt.hcl && echo planted && echo sibling > notes.txt && echo sibling-ok`,
		"--config", cfg)
	if code != 0 || !strings.Contains(planted, "planted") || !strings.Contains(planted, "sibling-ok") {
		t.Fatalf("the rest of the project should stay writable: exit %d\n%s", code, planted)
	}

	if after, _ := os.ReadFile(cfg); string(after) != string(before) {
		t.Errorf("agent.hcl changed on the host")
	}
	for _, p := range []string{"old.hcl", "copy.hcl"} {
		if _, err := os.Lstat(filepath.Join(se.proj, p)); err == nil {
			t.Errorf("%s exists on the host", p)
		}
	}

	for _, flags := range [][]string{{"--config", cfg}, nil} {
		out, _ := se.sh(t, `touch ~/probe 2>&1; echo x > /etc/sbrt-probe 2>&1; echo checked`, flags...)
		if !strings.Contains(out, "Read-only file system") || !strings.Contains(out, "checked") {
			t.Errorf("flags %v: the planted ./sbrt.hcl must not grant anything on the next run:\n%s", flags, out)
		}
		if _, err := os.Stat(filepath.Join(se.home, "probe")); err == nil {
			t.Errorf("flags %v: the planted ./sbrt.hcl made home writable", flags)
		}
	}
}
