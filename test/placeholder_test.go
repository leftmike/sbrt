//go:build linux

package test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxWritableProjectInUngrantedHome(t *testing.T) {
	se := newSandboxEnv(t)
	if err := os.Remove(filepath.Join(se.home, ".sbrt", "sbrt.hcl")); err != nil {
		t.Fatal(err)
	}
	flags := []string{"-w", ".", "-e", "PATH"}
	for _, p := range []string{"/usr", "/bin", "/lib", "/lib64"} {
		if _, err := os.Stat(p); err == nil {
			flags = append(flags, "-r", p)
		}
	}
	out, _ := se.sh(t, `touch made-here && echo "project writable"; touch ~/x 2>&1; ls -A ~`, flags...)
	for _, want := range []string{"project writable", "Read-only file system"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(se.proj, "made-here")); err != nil {
		t.Errorf("the write in the project should reach the host: %v", err)
	}
}
