//go:build linux

package test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/jsonlog"
)

const forgeProbe = `
import os
rec = b'{"kind":"file","pid":4242,"syscall":"openat","path":"/forged","access":"write"}\n'
for d in ("/proc/1/fd", "/proc/1/task/1/fd"):
    try:
        print(d, "LISTED", os.listdir(d))
    except PermissionError:
        print(d, "refused")
    for fd in range(3, 32):
        try:
            f = os.open("%s/%d" % (d, fd), os.O_WRONLY | os.O_NONBLOCK)
        except OSError:
            continue
        print(d, fd, "OPENED")
        os.write(f, rec)
try:
    os.open("/proc/1/mem", os.O_RDWR)
    print("mem OPENED")
except PermissionError:
    print("mem refused")
print("probe done")
`

func TestSandboxTraceCannotBeForged(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	se.write(t, filepath.Join(se.proj, "forge.py"), forgeProbe)
	logPath := filepath.Join(se.home, "forge.log")
	out, err := se.sbrt("--trace-file", logPath, "--", "/usr/bin/python3", "-I", "forge.py")
	if err != nil || !strings.Contains(out, "probe done") {
		t.Fatalf("exit %d:\n%s", exitCode(err), out)
	}
	if strings.Contains(out, "OPENED") || strings.Contains(out, "LISTED") {
		t.Errorf("the command reached __inner's fds:\n%s", out)
	}
	events, err := jsonlog.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Attrs["process.pid"] == int64(4242) {
			t.Errorf("forged record in the trace: %+v", e)
		}
	}
}
