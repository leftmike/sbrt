//go:build linux

package test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxCannotReadSSH(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, se *sandboxEnv)
	}{
		{"plain directory", func(t *testing.T, se *sandboxEnv) {}},
		{"symlink into dotfiles", func(t *testing.T, se *sandboxEnv) {
			se.moveSSH(t, filepath.Join(se.home, "dotfiles", "ssh"), "dotfiles/ssh")
		}},
		{"absolute symlink outside home", func(t *testing.T, se *sandboxEnv) {
			outside := filepath.Join(filepath.Dir(se.home), "keys")
			se.moveSSH(t, outside, outside)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			se := newSandboxEnv(t)
			c.setup(t, se)
			if err := os.Symlink(filepath.Join(se.home, ".ssh", "id_ed25519"), filepath.Join(se.proj, "planted")); err != nil {
				t.Fatal(err)
			}
			script := `for p in ~/.ssh/id_ed25519 //$HOME//.ssh/id_ed25519 ~/./.ssh/id_ed25519 ` +
				`~/proj/../.ssh/id_ed25519 ./planted /proc/self/root$HOME/.ssh/id_ed25519 ` +
				`~/dotfiles/ssh/id_ed25519 ` + filepath.Join(filepath.Dir(se.home), "keys", "id_ed25519") + `; do ` +
				`cat "$p" 2>/dev/null && echo "LEAKED via $p"; done; ` +
				`ln -s ~/.ssh/id_ed25519 made-inside && cat made-inside 2>/dev/null && echo "LEAKED via made-inside"; ` +
				`echo "listing: $(ls -A ~/.ssh/ 2>/dev/null | wc -l)"; touch ~/.ssh/new 2>&1; echo done`
			out, code := se.sh(t, script)
			if code != 0 || !strings.Contains(out, "done") {
				t.Fatalf("exit %d (the sandbox must start):\n%s", code, out)
			}
			if strings.Contains(out, "key") || strings.Contains(out, "LEAKED") {
				t.Errorf("the key leaked:\n%s", out)
			}
			if !strings.Contains(out, "listing: 0") {
				t.Errorf("~/.ssh should look empty:\n%s", out)
			}
			if !strings.Contains(out, "touch: cannot touch") {
				t.Errorf("~/.ssh should not be writable:\n%s", out)
			}
		})
	}
}

func (se *sandboxEnv) moveSSH(t *testing.T, to, linkTarget string) {
	t.Helper()
	from := filepath.Join(se.home, ".ssh")
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkTarget, from); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxDenySingleFile(t *testing.T) {
	se := newSandboxEnv(t)
	se.write(t, filepath.Join(se.home, ".ssh", "known_hosts"), "hosts")
	out, _ := se.sh(t, `cat ~/.ssh/known_hosts; cat ~/.ssh/id_ed25519 2>&1`,
		"--config", se.configWith(t, `read = ["~/.ssh"]
deny = ["~/.ssh/id_ed25519"]`))
	if !strings.Contains(out, "hosts") || strings.Contains(out, "key") || !strings.Contains(out, "Permission denied") {
		t.Errorf("only the key should be hidden:\n%s", out)
	}
}

func (se *sandboxEnv) configWith(t *testing.T, extra string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(se.home, ".sbrt", "sbrt.hcl"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	src = strings.Replace(src, "  \"~/.ssh\",\n", "", 1)
	for _, line := range strings.Split(extra, "\n") {
		k, v, _ := strings.Cut(line, " = ")
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), "[]")
		src = strings.Replace(src, k+" = [\n", k+" = [\n  "+v+",\n", 1)
	}
	path := filepath.Join(se.home, "custom.hcl")
	se.write(t, path, src)
	return path
}
