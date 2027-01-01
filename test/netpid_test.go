//go:build linux

package test

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/jsonlog"
)

const netPidProbe = `
import os, socket, sys, time
url = sys.argv[1]
PROXY = ("127.0.0.1", 3128)
def request(name):
    return ("GET %s/%s/%d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" % (url, name, os.getpid())).encode()
def finish(s):
    f = s.makefile("rb")
    status = f.readline().split()[1].decode()
    f.read()
    s.close()
    return status
def child(fn):
    pid = os.fork()
    if pid == 0:
        try: fn()
        finally: os._exit(0)
    return pid

def wait(pids):
    for p in pids: os.waitpid(p, 0)

r, w = os.pipe()
def concurrent():
    os.close(w); os.read(r, 1)
    s = socket.create_connection(PROXY); s.sendall(request("concurrent")); finish(s)
pids = [child(concurrent) for _ in range(8)]
os.close(w)
wait(pids)

s = socket.socket()
holder = child(lambda: time.sleep(1))
s.connect(PROXY); s.sendall(request("inherited")); finish(s)
wait([holder])

s = socket.socket(socket.AF_INET6)
s.connect(("::ffff:127.0.0.1", 3128)); s.sendall(request("mapped")); finish(s)

def leave():
    s = socket.create_connection(PROXY); s.sendall(request("leaves"))
wait([child(leave) for _ in range(20)])

def direct(prefix, name):
    s = socket.socket(socket.AF_UNIX); s.connect("/run/sbrt/proxy.sock")
    s.sendall(prefix + request(name))
    return finish(s)
print("direct", direct(b"", "direct"))
print("forged", direct(b"\0\0\0\1", "forged"))
print("probe done")
`

func TestSandboxNetPids(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	se.write(t, filepath.Join(se.proj, "netpid.py"), netPidProbe)
	logPath := filepath.Join(se.home, "netpid.log")
	out, err := se.sbrt("-a", "127.0.0.1", "--trace-file", logPath, "--", "/usr/bin/python3", "-I", "netpid.py", srv.URL)
	if err != nil || !strings.Contains(out, "probe done") {
		t.Fatalf("exit %d:\n%s", exitCode(err), out)
	}
	if !strings.Contains(out, "direct 200") || !strings.Contains(out, "forged 400") {
		t.Errorf("direct connections:\n%s", out)
	}

	events, err := jsonlog.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, e := range events {
		url, _ := e.Attrs["url.full"].(string)
		name, want, ok := strings.Cut(strings.TrimPrefix(url, srv.URL+"/"), "/")
		if e.Name != "sbrt.net.request" || !ok {
			continue
		}
		count[name]++
		pid, known := e.Attrs["process.pid"].(int64)
		switch {
		case name == "direct" || name == "forged":
			if known {
				t.Errorf("%s: a direct connection has pid %d", name, pid)
			}
		case known && strconv.FormatInt(pid, 10) != want:
			t.Errorf("%s: pid %d, want %s", name, pid, want)
		case !known && name != "leaves":
			t.Errorf("%s: no pid, want %s", name, want)
		}
	}
	t.Logf("requests: %v", count)
	if count["concurrent"] != 8 || count["inherited"] != 1 || count["mapped"] != 1 || count["direct"] != 1 || count["forged"] != 0 {
		t.Errorf("requests: %v", count)
	}
}

func TestSandboxNoTraceSendsNoPreamble(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("untraced hello"))
	}))
	defer srv.Close()
	out, code := se.sh(t, "NO_PROXY= no_proxy= curl -sS "+srv.URL, "-a", "127.0.0.1", "--no-trace")
	if code != 0 || !strings.Contains(out, "untraced hello") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}
