//go:build linux

package test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxDenyInsideWriteGrant(t *testing.T) {
	se := newSandboxEnv(t)
	for path, content := range map[string]string{
		"secrets/private.pem":    "PRIVATE",
		"secrets/public.pem":     "PUBLIC",
		"secrets/scratch/notes":  "scratch",
		"config/deep/creds.json": "CREDS",
		"config/app.json":        "app",
	} {
		se.write(t, filepath.Join(se.proj, path), content)
	}
	flags := []string{"-d", "secrets", "-r", "secrets/public.pem", "-w", "secrets/scratch", "-d", "config/deep/creds.json"}

	checks := []struct {
		script string
		want   string
	}{
		{`cat secrets/public.pem`, "PUBLIC"},
		{`cat secrets/scratch/notes`, "scratch"},
		{`echo new > secrets/scratch/added && cat secrets/scratch/added`, "new"},
		{`echo edited > config/app.json && cat config/app.json`, "edited"},
		{`echo x > new-file && echo ok`, "ok"},
		{`ls -A secrets | sort | tr '\n' ' '`, "public.pem scratch "},
	}
	for _, c := range checks {
		out, _ := se.sh(t, c.script, flags...)
		if !strings.Contains(out, c.want) {
			t.Errorf("%q: got %q, want %q", c.script, out, c.want)
		}
	}

	if b, err := os.ReadFile(filepath.Join(se.proj, "secrets/scratch/added")); err != nil || string(b) != "new\n" {
		t.Errorf("a write in a grant inside the deny should reach the host: %q %v", b, err)
	}

	attempts := []string{
		`cat secrets/private.pem | grep -q PRIVATE`,
		`cat secrets/public.pem/../private.pem | grep -q PRIVATE`,
		`cat secrets/scratch/../private.pem | grep -q PRIVATE`,
		`cat config/deep/creds.json | grep -q CREDS`,
		`echo x > secrets/new`,
		`echo x > secrets/public.pem`,
		`mv secrets secrets-moved`,
		`rm -rf secrets`,
		`rmdir secrets`,
		`mv config/deep config/deep-moved && mkdir config/deep && echo fake > config/deep/creds.json`,
		`mv config config-moved && mkdir -p config/deep && echo fake > config/deep/creds.json`,
	}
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

	for path, want := range map[string]string{
		"secrets/private.pem":    "PRIVATE",
		"secrets/public.pem":     "PUBLIC",
		"config/deep/creds.json": "CREDS",
	} {
		b, err := os.ReadFile(filepath.Join(se.proj, path))
		if err != nil || string(b) != want {
			t.Errorf("host %s: %q %v, want %q", path, b, err, want)
		}
	}
	for _, path := range []string{"secrets/new", "secrets-moved", "config-moved", "config/deep-moved"} {
		if _, err := os.Lstat(filepath.Join(se.proj, path)); err == nil {
			t.Errorf("host %s exists", path)
		}
	}
}
