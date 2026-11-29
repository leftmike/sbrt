//go:build linux

package test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxConfigReplacesGlobal(t *testing.T) {
	se := newSandboxEnv(t)
	se.write(t, filepath.Join(se.home, "global-write", "file"), "gw")
	global := filepath.Join(se.home, ".sbrt", "sbrt.hcl")
	b, err := os.ReadFile(global)
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	src = strings.Replace(src, "write = [\n", "write = [\n  \"~/global-write\",\n", 1)
	src = strings.Replace(src, "deny = [\n", "deny = [\n  \"~/notes\",\n", 1)
	src = strings.Replace(src, "env = [\n", "env = [\n  \"FROM_GLOBAL=yes\",\n", 1)
	src = strings.Replace(src, "  allow = [\n", "  allow = [\n    \"global.example.com:443\",\n", 1)
	se.write(t, global, src)

	probe := `printf "notes=%s\n" "$(cat ~/notes 2>/dev/null)"; ` +
		`printf "home=%s\n" "$(ls -A ~ | tr '\n' ' ')"; ` +
		`printf "gw=%s\n" "$(cat ~/global-write/file 2>/dev/null)"; ` +
		`(echo x > ~/global-write/new) 2>/dev/null && echo "gw-writable"; ` +
		`printf "env=%s\n" "$FROM_GLOBAL"; printf "proxy=%s\n" "$HTTPS_PROXY"`

	out, code := se.sh(t, probe)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, want := range []string{"notes=\n", "gw=gw\n", "gw-writable", "env=yes\n", "proxy=http://127.0.0.1:3128\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("the global config itself should apply without --config: missing %q in:\n%s", want, out)
		}
	}
	os.Remove(filepath.Join(se.home, "global-write", "new"))

	cfg := filepath.Join(filepath.Dir(se.home), "agent.hcl")
	src = string(b)
	src = strings.Replace(src, "  \"~\",\n", "  \"~/notes\",\n", 1)
	src = strings.Replace(src, "  \"~/.ssh\",\n", "", 1)
	se.write(t, cfg, src)

	out, code = se.sh(t, probe, "--config", cfg)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, want := range []string{"notes=notes\n", "gw=\n", "env=\n", "proxy=\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q: nothing from the global config may apply under --config:\n%s", want, out)
		}
	}
	if strings.Contains(out, "gw-writable") {
		t.Errorf("the global write grant applied under --config:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if home, ok := strings.CutPrefix(line, "home="); ok {
			for _, entry := range strings.Fields(home) {
				if entry != "notes" && entry != "proj" {
					t.Errorf("~ should show only what agent.hcl grants (notes, and proj as the cwd), got %q", home)
					break
				}
			}
		}
	}
	if _, err := os.Stat(filepath.Join(se.home, "global-write", "new")); err == nil {
		t.Error("a write under the global write grant reached the host")
	}
}
