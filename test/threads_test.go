//go:build linux

package test

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/jsonlog"
)

const threadProbe = `
import os, threading
def touch():
    if threading.get_native_id() == os.getpid(): raise SystemExit("not a thread")
    os.close(os.open("made-by-%d" % os.getpid(), os.O_CREAT | os.O_WRONLY, 0o644))
    os.rename("made-by-%d" % os.getpid(), "moved-by-%d" % os.getpid())
def run():
    t = threading.Thread(target=touch); t.start(); t.join()
run()
pid = os.fork()
if pid == 0:
    run(); os._exit(0)
os.waitpid(pid, 0)
print("probe done")
`

func TestSandboxFileRecordsFromThreads(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	se.write(t, filepath.Join(se.proj, "threads.py"), threadProbe)
	logPath := filepath.Join(se.home, "threads.log")
	out, err := se.sbrt("--trace-file", logPath, "--", "/usr/bin/python3", "-I", "threads.py")
	if err != nil || !strings.Contains(out, "probe done") {
		t.Fatalf("exit %d:\n%s", exitCode(err), out)
	}
	events, err := jsonlog.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		p, _ := e.Attrs["file.path"].(string)
		_, want, ok := strings.Cut(filepath.Base(p), "-by-")
		if !ok {
			continue
		}
		n++
		if pid, _ := e.Attrs["process.pid"].(int64); strconv.FormatInt(pid, 10) != want {
			t.Errorf("%v %s: pid %d", e.Attrs["sbrt.file.access"], filepath.Base(p), pid)
		}
	}
	if n != 6 {
		t.Errorf("%d records, want 6", n)
	}
}
