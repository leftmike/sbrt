//go:build linux

package test

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/leftmike/sbrt/jsonlog"
)

const accessProbe = `
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
def openat2(path, flags):
    how = (ctypes.c_uint64 * 3)(flags, 0, 0)
    os.close(libc.syscall(ctypes.c_long(437), ctypes.c_long(-100), path, ctypes.byref(how), ctypes.c_long(24)))
def op(path, flags):
    os.close(os.open(path, flags, 0o644))
os.mkdir("w")
op("w/a", os.O_WRONLY | os.O_CREAT | os.O_EXCL)
op("w/a", os.O_RDONLY)
op("w/a", os.O_WRONLY | os.O_APPEND)
op("w/a", os.O_PATH)
openat2(b"w/a", os.O_RDWR)
libc.syscall(ctypes.c_long(437), ctypes.c_long(-100), b"w/a", ctypes.c_long(8), ctypes.c_long(24))
os.stat("w/a")
os.chmod("w/a", 0o600)
os.link("w/a", "w/b")
os.rename("w/b", "w/c")
os.unlink("w/c")
try: os.unlink("w/missing")
except FileNotFoundError: pass
print("probe done")
`

func TestSandboxFileAccess(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	se.write(t, filepath.Join(se.proj, "probe.py"), accessProbe)
	logPath := filepath.Join(se.home, "access.log")
	out, err := se.sbrt("--trace-file", logPath, "--", "/usr/bin/python3", "-I", "probe.py")
	if err != nil || !strings.Contains(out, "probe done") {
		t.Fatalf("exit %d:\n%s", exitCode(err), out)
	}
	events, err := jsonlog.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, e := range events {
		p, _ := e.Attrs["file.path"].(string)
		rel, ok := strings.CutPrefix(p, se.proj+"/w")
		if e.Name != "sbrt.file" || !ok {
			continue
		}
		line := fmt.Sprintf("%v w%s", e.Attrs["sbrt.file.access"], rel)
		if role, ok := e.Attrs["sbrt.file.role"]; ok {
			line += fmt.Sprintf(" %v", role)
		}
		if flags, ok := e.Attrs["sbrt.file.flags"].(int64); ok {
			line += fmt.Sprintf(" %#x", flags&^unix.O_CLOEXEC)
		}
		got = append(got, line)
	}
	want := []string{
		"create w",
		fmt.Sprintf("create w/a %#x", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL),
		"read w/a 0x0",
		fmt.Sprintf("write w/a %#x", unix.O_WRONLY|unix.O_APPEND),
		fmt.Sprintf("stat w/a %#x", unix.O_PATH),
		fmt.Sprintf("write w/a %#x", unix.O_RDWR),
		"other w/a",
		"stat w/a",
		"other w/a",
		"link w/a from",
		"link w/b to",
		"rename w/b from",
		"rename w/c to",
		"delete w/c",
		"delete w/missing",
	}
	if g, w := strings.Join(got, "\n"), strings.Join(want, "\n"); g != w {
		t.Errorf("records:\n%s\nwant:\n%s", g, w)
	}
}
