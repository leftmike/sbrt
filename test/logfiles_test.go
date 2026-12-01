//go:build linux

package test

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const logFilesProbe = `
import ctypes, json, os, sys
libc = ctypes.CDLL(None, use_errno=True)
NR = json.loads(sys.argv[1])
CWD = -100
home = os.environ["HOME"]
buf = ctypes.create_string_buffer(4096)

def sc(name, *args):
    a = [ctypes.c_long(x) if isinstance(x, int) else ctypes.c_char_p(x.encode()) if isinstance(x, str) else x for x in args]
    return libc.syscall(ctypes.c_long(NR[name]), *a)

d = os.open("src", os.O_RDONLY | os.O_DIRECTORY)
h = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
os.close(sc("openat", d, "f1", os.O_CREAT | os.O_WRONLY, 0o644))
sc("mkdirat", d, "dir", 0o755)
sc("newfstatat", d, "f1", buf, 0)
sc("statx", d, "f1", 0, 0xfff, buf)
sc("faccessat", d, "f1", 0)
sc("faccessat2", d, "f1", 0, 0)
sc("symlinkat", "f1", d, "sym")
sc("readlinkat", d, "sym", buf, 4096)
sc("linkat", d, "f1", d, "dir/hard", 0)
sc("renameat2", d, "dir/hard", d, "dir/moved", 0)
sc("fchmodat", d, "f1", 0o600)
sc("fchownat", d, "f1", -1, -1, 0)
sc("utimensat", d, "f1", None, 0)
sc("mknodat", d, "fifo", 0o010644, 0)
how = (ctypes.c_uint64 * 3)(os.O_RDONLY, 0, 0)
os.close(sc("openat2", d, "f1", ctypes.byref(how), 24))
sc("unlinkat", d, "sym", 0)
sc("truncate", "src/f1", 0)
sc("newfstatat", d, "/etc/passwd", buf, 0)

sc("newfstatat", h, "notes", buf, 0)
sc("newfstatat", h, ".sbrt/sbrt.hcl", buf, 0)
for _ in range(3):
    sc("newfstatat", h, ".ssh/id_ed25519", buf, 0)
    sc("newfstatat", CWD, "/etc/shadow", buf, 0)
    sc("newfstatat", CWD, "/opt/nothing/here", buf, 0)
sc("newfstatat", CWD, "/proc/self/status", buf, 0)

sc("chdir", "src")
os.close(sc("openat", CWD, "cwdrel", os.O_CREAT | os.O_WRONLY, 0o644))
sc("newfstatat", CWD, "../src/./dir/../f1", buf, 0)

pid = os.fork()
if pid == 0:
    os.chdir("dir")
    sc("newfstatat", CWD, "child-rel", buf, 0)
    os._exit(0)
os.waitpid(pid, 0)
sc("newfstatat", CWD, "parent-rel", buf, 0)

pid = os.fork()
if pid == 0:
    ub = os.open("/usr/bin", os.O_RDONLY | os.O_DIRECTORY)
    argv = (ctypes.c_char_p * 2)(b"true", None)
    envp = (ctypes.c_char_p * 1)(None)
    sc("execveat", ub, "true", argv, envp, 0)
    os._exit(99)
_, st = os.waitpid(pid, 0)
print("execveat child exit", os.waitstatus_to_exitcode(st))

if "open" in NR:
    os.chdir("..")
    os.close(sc("open", "legacy", os.O_CREAT | os.O_WRONLY, 0o644))
    os.close(sc("creat", "legacy-creat", 0o644))
    sc("stat", "legacy", buf)
    sc("lstat", "legacy", buf)
    sc("access", "legacy", 0)
    sc("mkdir", "ldir", 0o755)
    sc("rmdir", "ldir")
    sc("symlink", "legacy", "lsym")
    sc("readlink", "lsym", buf, 4096)
    sc("link", "legacy", "lhard")
    sc("rename", "lhard", "lmoved")
    sc("renameat", CWD, "lmoved", d, "lmoved")
    sc("chmod", "legacy", 0o600)
    sc("chown", "legacy", -1, -1)
    sc("lchown", "lsym", -1, -1)
    sc("utime", "legacy", None)
    sc("utimes", "legacy", None)
    sc("futimesat", d, "f1", None)
    sc("mknod", "lfifo", 0o010644, 0)
    sc("unlink", "lsym")
print("probe done")
`

var logFilesNR = map[string]map[string]int{
	"amd64": {
		"openat": 257, "mkdirat": 258, "newfstatat": 262, "statx": 332, "faccessat": 269, "faccessat2": 439,
		"symlinkat": 266, "readlinkat": 267, "linkat": 265, "renameat2": 316, "fchmodat": 268, "fchownat": 260,
		"utimensat": 280, "mknodat": 259, "openat2": 437, "unlinkat": 263, "truncate": 76, "chdir": 80,
		"execveat": 322,
		"open":     2, "creat": 85, "stat": 4, "lstat": 6, "access": 21, "mkdir": 83, "rmdir": 84, "symlink": 88,
		"readlink": 89, "link": 86, "rename": 82, "renameat": 264, "chmod": 90, "chown": 92, "lchown": 94,
		"utime": 132, "utimes": 235, "futimesat": 261, "mknod": 133, "unlink": 87,
	},
	"arm64": {
		"openat": 56, "mkdirat": 34, "newfstatat": 79, "statx": 291, "faccessat": 48, "faccessat2": 439,
		"symlinkat": 36, "readlinkat": 78, "linkat": 37, "renameat2": 276, "fchmodat": 53, "fchownat": 54,
		"utimensat": 88, "mknodat": 33, "openat2": 437, "unlinkat": 35, "truncate": 45, "chdir": 49,
		"execveat": 281,
	},
}

func TestSandboxLogFilesSyscalls(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	nr, ok := logFilesNR[runtime.GOARCH]
	if !ok {
		t.Skipf("no syscall table for %s", runtime.GOARCH)
	}
	nrJSON, _ := json.Marshal(nr)
	se.write(t, filepath.Join(se.proj, "probe.py"), logFilesProbe)
	logPath := filepath.Join(se.home, "files.log")
	out, err := se.sbrt("-v", "--trace-file", logPath, "--", "/usr/bin/python3", "-I", "probe.py", string(nrJSON))
	if err != nil || !strings.Contains(out, "probe done") {
		t.Fatalf("exit %d:\n%s", exitCode(err), out)
	}
	if !strings.Contains(out, "execveat child exit 0") {
		t.Errorf("execveat of /usr/bin/true failed:\n%s", out)
	}

	src := filepath.Join(se.proj, "src")
	want := [][3]string{
		{"openat", "write", src},
		{"openat", "write", src + "/f1"},
		{"mkdirat", "write", src + "/dir"},
		{"newfstatat", "write", src + "/f1"},
		{"statx", "write", src + "/f1"},
		{"faccessat", "write", src + "/f1"},
		{"faccessat2", "write", src + "/f1"},
		{"symlinkat", "write", src + "/sym"},
		{"readlinkat", "write", src + "/sym"},
		{"linkat", "write", src + "/f1"},
		{"linkat", "write", src + "/dir/hard"},
		{"renameat2", "write", src + "/dir/hard"},
		{"renameat2", "write", src + "/dir/moved"},
		{"fchmodat", "write", src + "/f1"},
		{"fchownat", "write", src + "/f1"},
		{"utimensat", "write", src + "/f1"},
		{"mknodat", "write", src + "/fifo"},
		{"openat2", "write", src + "/f1"},
		{"unlinkat", "write", src + "/sym"},
		{"truncate", "write", src + "/f1"},
		{"newfstatat", "read", "/etc/passwd"},
		{"openat", "read", se.home},
		{"newfstatat", "read", se.home + "/notes"},
		{"newfstatat", "deny", se.home + "/.ssh/id_ed25519"},
		{"newfstatat", "sbrt", se.home + "/.sbrt/sbrt.hcl"},
		{"newfstatat", "outside", "/etc/shadow"},
		{"newfstatat", "outside", "/opt/nothing/here"},
		{"newfstatat", "sandbox", "/proc/self/status"},
		{"chdir", "write", src},
		{"openat", "write", src + "/cwdrel"},
		{"newfstatat", "write", src + "/f1"},
		{"newfstatat", "write", src + "/dir/child-rel"},
		{"newfstatat", "write", src + "/parent-rel"},
		{"execveat", "read", "/usr/bin/true"},
		{"execve", "read", "/usr/bin/python3"},
	}
	if runtime.GOARCH == "amd64" {
		for _, l := range [][2]string{
			{"open", "legacy"}, {"creat", "legacy-creat"}, {"stat", "legacy"}, {"lstat", "legacy"},
			{"access", "legacy"}, {"mkdir", "ldir"}, {"rmdir", "ldir"}, {"symlink", "lsym"},
			{"readlink", "lsym"}, {"link", "legacy"}, {"link", "lhard"}, {"rename", "lhard"},
			{"rename", "lmoved"}, {"chmod", "legacy"}, {"chown", "legacy"}, {"lchown", "lsym"},
			{"utime", "legacy"}, {"utimes", "legacy"}, {"mknod", "lfifo"}, {"unlink", "lsym"},
		} {
			want = append(want, [3]string{l[0], "write", filepath.Join(se.proj, l[1])})
		}
		want = append(want,
			[3]string{"renameat", "write", filepath.Join(se.proj, "lmoved")},
			[3]string{"renameat", "write", src + "/lmoved"},
			[3]string{"futimesat", "write", src + "/f1"})
	}

	recs := readFileLog(t, logPath)
	seen := map[[3]string]bool{}
	for _, r := range recs {
		seen[r] = true
		if !strings.HasPrefix(r[2], "/") {
			t.Errorf("relative path in the log: %v", r)
		}
	}
	for _, w := range want {
		if !seen[w] {
			t.Errorf("log missing %s %s %s", w[0], w[1], w[2])
		}
	}

	var flagged []string
	dup := map[string]bool{}
	for _, r := range recs {
		if (r[1] == "deny" || r[1] == "outside") && !dup[r[2]] {
			dup[r[2]] = true
			flagged = append(flagged, r[2])
		}
	}
	sort.Strings(flagged)
	var summary string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "sbrt: ") && strings.Contains(l, "outside your grants") {
			summary = l
		}
	}
	for _, p := range []string{"~/.ssh/id_ed25519", "/etc/shadow", "/opt/nothing/here"} {
		if !strings.Contains(summary, p) {
			t.Errorf("summary missing %s: %q", p, summary)
		}
	}
	if n := len(flagged); !strings.HasPrefix(summary, "sbrt: "+strconv.Itoa(n)+" path") {
		t.Errorf("summary should count %d denied and outside paths %v: %q", n, flagged, summary)
	}
	if t.Failed() {
		b, _ := os.ReadFile(logPath)
		t.Logf("log:\n%s", b)
	}
}

func readFileLog(t *testing.T, path string) [][3]string {
	t.Helper()
	var recs [][3]string
	sc := bufio.NewScanner(strings.NewReader(traceText(t, path, "file")))
	for sc.Scan() {
		fields := strings.SplitN(sc.Text(), " ", 5)
		if len(fields) != 5 {
			t.Errorf("malformed log line %q", sc.Text())
			continue
		}
		recs = append(recs, [3]string{fields[2], fields[3], fields[4]})
	}
	return recs
}

func TestSandboxLogFilesSignals(t *testing.T) {
	se := newSandboxEnv(t)
	flags := []string{"--trace-file", filepath.Join(se.home, "f.log")}
	for script, want := range map[string]int{
		"exit 7":        7,
		"kill -SEGV $$": 128 + int(syscall.SIGSEGV),
		"kill -INT $$":  128 + int(syscall.SIGINT),
		"trap 'exit 3' USR1; kill -USR1 $$; sleep 5": 3,
	} {
		if out, code := se.sh(t, script, flags...); code != want {
			t.Errorf("%q: exit %d, want %d\n%s", script, code, want, out)
		}
	}

	for _, c := range []struct {
		sig    syscall.Signal
		script string
		want   int
	}{
		{syscall.SIGTERM, "trap 'exit 11' TERM; echo ready; while :; do sleep 0.05; done", 11},
		{syscall.SIGHUP, "trap 'exit 12' HUP; echo ready; while :; do sleep 0.05; done", 12},
		{syscall.SIGTERM, "echo ready; exec sleep 30", 128 + int(syscall.SIGTERM)},
	} {
		cmd := se.command(append(flags, "--", "sh", "-c", c.script)...)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if line, _ := bufio.NewReader(stdout).ReadString('\n'); line != "ready\n" {
			t.Fatalf("first line %q", line)
		}
		start := time.Now()
		cmd.Process.Signal(c.sig)
		err = cmd.Wait()
		if got := exitCode(err); got != c.want {
			t.Errorf("%v to %q: exit %d, want %d", c.sig, c.script, got, c.want)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%v to %q took %v", c.sig, c.script, d)
		}
	}
}
