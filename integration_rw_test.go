//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const erofsProbe = `
import errno, os, sys
home = os.environ["HOME"]
ops = {
    "create":  lambda: open(home + "/new", "w"),
    "write":   lambda: open(home + "/notes", "a"),
    "mkdir":   lambda: os.mkdir(home + "/dir"),
    "unlink":  lambda: os.unlink(home + "/notes"),
    "rename":  lambda: os.rename(home + "/notes", home + "/moved"),
    "chmod":   lambda: os.chmod(home + "/notes", 0o600),
    "symlink": lambda: os.symlink("/x", home + "/sym"),
    "link":    lambda: os.link(home + "/notes", home + "/hard"),
    "utime":   lambda: os.utime(home + "/notes", (0, 0)),
}
for name, op in ops.items():
    try:
        op()
        print(name, "SUCCEEDED")
    except OSError as e:
        print(name, errno.errorcode[e.errno])
`

func TestSandboxReadOnlyHomeIsEROFS(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	se.write(t, filepath.Join(se.proj, "probe.py"), erofsProbe)
	out, _ := se.sbrt("--", "python3", "probe.py")
	for _, op := range []string{"create", "write", "mkdir", "unlink", "rename", "chmod", "symlink", "link", "utime"} {
		if !strings.Contains(out, op+" EROFS\n") {
			t.Errorf("%s on the read-only home: want EROFS\n%s", op, out)
		}
	}
}

func TestSandboxProjectWritesReachHost(t *testing.T) {
	se := newSandboxEnv(t)
	script := strings.Join([]string{
		`umask 022`,
		`mkdir -p a/b/c && echo deep > a/b/c/file`,
		`echo one > f1 && mv f1 f2`,
		`echo gone > tmp && rm tmp`,
		`ln -s f2 sym && ln f2 hard`,
		`head -c 5000000 /dev/zero > big`,
		`echo exec > script.sh && chmod 755 script.sh`,
		`flock lockfile -c 'echo locked > lockfile'`,
		`python3 -c 'import os; f=open("synced","w"); f.write("s"); f.flush(); os.fsync(f.fileno())' 2>/dev/null || echo s > synced`,
		`echo done`,
	}, " && ")
	out, code := se.sh(t, script)
	if code != 0 || !strings.Contains(out, "done") {
		t.Fatalf("exit %d:\n%s", code, out)
	}

	uid := uint32(os.Getuid())
	check := func(rel, content string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(se.proj, rel)
		fi, err := os.Lstat(path)
		if err != nil {
			t.Errorf("%s: %v", rel, err)
			return
		}
		if st := fi.Sys().(*syscall.Stat_t); st.Uid != uid {
			t.Errorf("%s is owned by uid %d, want %d", rel, st.Uid, uid)
		}
		if mode != 0 && fi.Mode().Perm() != mode {
			t.Errorf("%s mode %v, want %v", rel, fi.Mode().Perm(), mode)
		}
		if content != "" {
			if b, _ := os.ReadFile(path); string(b) != content {
				t.Errorf("%s content %q, want %q", rel, b, content)
			}
		}
	}
	check("a/b/c/file", "deep\n", 0o644)
	check("a/b", "", 0o755)
	check("f2", "one\n", 0o644)
	check("script.sh", "exec\n", 0o755)
	check("lockfile", "locked\n", 0)
	check("synced", "s", 0)
	for _, gone := range []string{"f1", "tmp"} {
		if _, err := os.Lstat(filepath.Join(se.proj, gone)); err == nil {
			t.Errorf("%s should not exist", gone)
		}
	}
	if target, err := os.Readlink(filepath.Join(se.proj, "sym")); err != nil || target != "f2" {
		t.Errorf("symlink: %q %v", target, err)
	}
	a, _ := os.Stat(filepath.Join(se.proj, "f2"))
	b, _ := os.Stat(filepath.Join(se.proj, "hard"))
	if a == nil || b == nil || !os.SameFile(a, b) {
		t.Error("hard link should share the inode on the host")
	}
	if fi, err := os.Stat(filepath.Join(se.proj, "big")); err != nil || fi.Size() != 5000000 {
		t.Errorf("big: %v %v", fi, err)
	}
}
