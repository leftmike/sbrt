//go:build linux

package test

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/leftmike/sbrt/jsonlog"
)

var sbrtBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sbrt-bin-")
	if err != nil {
		panic(err)
	}
	sbrtBin = filepath.Join(dir, "sbrt")
	if out, err := exec.Command("go", "build", "-o", sbrtBin, "..").CombinedOutput(); err != nil {
		os.Stderr.Write(out)
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type sandboxEnv struct {
	home, proj string
	env        []string
}

func newSandboxEnv(t *testing.T) *sandboxEnv {
	t.Helper()
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}
	if err := exec.Command("bwrap", "--unshare-all", "--ro-bind", "/", "/", "true").Run(); err != nil {
		t.Skipf("bwrap can't create namespaces here: %v", err)
	}

	root := t.TempDir()
	se := &sandboxEnv{
		home: filepath.Join(root, "home"),
		proj: filepath.Join(root, "home", "proj"),
	}
	se.env = []string{"HOME=" + se.home, "PATH=" + os.Getenv("PATH"), "HOSTONLY=h", "PASSME=p"}
	for path, content := range map[string]string{
		"notes":               "notes",
		".ssh/id_ed25519":     "key",
		"secrets/public.pem":  "pub",
		"secrets/private.pem": "priv",
		"proj/.env":           "TOKEN=x",
		"proj/.git/hooks/pre": "hook",
		"proj/src/main.go":    "package main",
		"outside/file":        "outside",
	} {
		se.write(t, filepath.Join(se.home, path), content)
	}
	if out, err := se.sbrt("init"); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	global := filepath.Join(se.home, ".sbrt", "sbrt.hcl")
	b, err := os.ReadFile(global)
	if err != nil {
		t.Fatal(err)
	}
	head, rest, _ := strings.Cut(string(b), "  allow = [\n")
	_, tail, _ := strings.Cut(rest, "  ]\n")
	se.write(t, global, head+"  allow = [\n  ]\n"+tail)
	return se
}

func (se *sandboxEnv) write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (se *sandboxEnv) command(args ...string) *exec.Cmd {
	cmd := exec.Command(sbrtBin, args...)
	cmd.Dir = se.proj
	cmd.Env = se.env
	return cmd
}

func (se *sandboxEnv) sbrt(args ...string) (string, error) {
	out, err := se.command(args...).CombinedOutput()
	return string(out), err
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

func (se *sandboxEnv) sh(t *testing.T, script string, flags ...string) (string, int) {
	t.Helper()
	args := append(flags, "--", "sh", "-c", script)
	out, err := se.sbrt(args...)
	return out, exitCode(err)
}

func TestSandboxFilesystem(t *testing.T) {
	se := newSandboxEnv(t)
	flags := []string{"-r", "~/secrets/public.pem", "-r", ".git/hooks", "-d", "~/secrets", "-d", ".env"}

	cases := []struct {
		name, script, want string
	}{
		{"home is readable", "cat ~/notes", "notes"},
		{"home is read-only", "touch ~/new 2>&1", "Read-only file system"},
		{"project is writable", "echo hi > out && cat out", "hi"},
		{"denied dir is empty", "ls -A ~/.ssh | wc -l", "0"},
		{"denied dir is read-only", "touch ~/.ssh/x 2>&1", "Read-only file system"},
		{"denied file can't be read", "cat .env 2>&1", "Permission denied"},
		{"grant inside a denied dir is visible", "cat ~/secrets/public.pem", "pub"},
		{"rest of the denied dir is hidden", "cat ~/secrets/private.pem 2>&1", "No such file"},
		{"read-only carve-out in a write grant", "touch .git/hooks/x 2>&1", "Read-only file system"},
		{"rest of the write grant stays writable", "touch src/new && echo ok", "ok"},
		{"global config dir is masked", "ls -A ~/.sbrt | wc -l", "0"},
		{"private /tmp", "touch /tmp/x && ls /tmp", "x"},
		{"paths outside grants are invisible", "ls /root 2>&1; ls /var 2>&1", "No such file"},
		{"only loopback", "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '", "lo"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, code := se.sh(t, c.script, flags...)
			if !strings.Contains(out, c.want) {
				t.Errorf("exit %d, output:\n%s\nwant substring %q", code, out, c.want)
			}
		})
	}

	if _, err := os.Stat(filepath.Join(se.proj, "out")); err != nil {
		t.Errorf("write to the project should reach the host: %v", err)
	}
	if _, err := os.Stat(filepath.Join(se.home, "new")); err == nil {
		t.Error("write to the read-only home reached the host")
	}
}

func TestSandboxUngrantedHomeAndCwd(t *testing.T) {
	se := newSandboxEnv(t)
	if err := os.Remove(filepath.Join(se.home, ".sbrt", "sbrt.hcl")); err != nil {
		t.Fatal(err)
	}
	var flags []string
	for _, p := range []string{"/usr", "/bin", "/lib", "/lib64"} {
		if _, err := os.Stat(p); err == nil {
			flags = append(flags, "-r", p)
		}
	}
	flags = append(flags, "-e", "PATH")
	out, code := se.sh(t, `pwd; ls -A | wc -l; touch x 2>&1; ls -A ~ | wc -l`, flags...)
	for _, want := range []string{se.proj, "0", "Read-only file system"} {
		if !strings.Contains(out, want) {
			t.Errorf("exit %d, missing %q in:\n%s", code, want, out)
		}
	}
}

func TestSandboxConfigInProjectMasked(t *testing.T) {
	se := newSandboxEnv(t)
	path := filepath.Join(se.proj, "agent.hcl")
	if out, err := se.sbrt("init", "-o", path); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	tmpl, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := strings.Replace(string(tmpl), `  "~",`+"\n", "", 1)
	content = strings.Replace(content, "env = [\n", "env = [\n  \"CI=1\",\n", 1)
	se.write(t, path, content)

	se.write(t, filepath.Join(se.proj, "sbrt.hcl"), `write = ["/"]`)
	out, _ := se.sh(t, `echo "CI=$CI"; cat ~/notes 2>&1; cat agent.hcl 2>&1; echo 'env = ["X=1"]' > agent.hcl 2>&1`,
		"--config", path)
	for _, want := range []string{"CI=1", "No such file", "Permission denied"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "notes\n") {
		t.Errorf("agent.hcl dropped ~, so the global config's home grant must not apply:\n%s", out)
	}
	if b, _ := os.ReadFile(path); string(b) != content {
		t.Errorf("the agent changed agent.hcl: %q", b)
	}

	out, _ = se.sh(t, `touch ~/probe 2>&1`)
	if !strings.Contains(out, "Read-only file system") {
		t.Errorf("./sbrt.hcl must be ignored, so its write = [\"/\"] must not make ~ writable:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(se.home, "probe")); err == nil {
		t.Error("./sbrt.hcl was applied: ~/probe reached the host")
	}
}

func TestSandboxExitCodes(t *testing.T) {
	se := newSandboxEnv(t)
	cases := []struct {
		script string
		want   int
	}{
		{"exit 0", 0},
		{"exit 7", 7},
		{"kill -TERM $$", 128 + int(syscall.SIGTERM)},
		{"kill -KILL $$", 128 + int(syscall.SIGKILL)},
	}
	for _, c := range cases {
		if out, code := se.sh(t, c.script); code != c.want {
			t.Errorf("%q: exit %d, want %d\n%s", c.script, code, c.want, out)
		}
	}
	if out, err := se.sbrt("--", "no-such-command"); exitCode(err) != 127 {
		t.Errorf("missing command: exit %d\n%s", exitCode(err), out)
	}
}

func TestSandboxSignals(t *testing.T) {
	se := newSandboxEnv(t)
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		cmd := se.command("--", "sh", "-c", `trap 'echo got signal; exit 3' TERM HUP; echo ready; sleep 10 & wait`)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(stdout)
		if line, err := r.ReadString('\n'); err != nil || line != "ready\n" {
			t.Fatalf("%v: first line %q, %v", sig, line, err)
		}
		cmd.Process.Signal(sig)
		rest, _ := io.ReadAll(r)
		err = cmd.Wait()
		if exitCode(err) != 3 || !strings.Contains(string(rest), "got signal") {
			t.Errorf("%v: exit %d, output %q", sig, exitCode(err), rest)
		}
	}
}

func openPty(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no pty: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return master, slave
}

func TestSandboxInteractiveShell(t *testing.T) {
	se := newSandboxEnv(t)
	master, slave := openPty(t)
	defer master.Close()

	cmd := se.command("sh")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()

	var out strings.Builder
	done := make(chan struct{})
	go func() {
		io.Copy(&out, master)
		close(done)
	}()
	master.Write([]byte("trap 'echo trapped INT' INT; kill -INT $$; exit 3\n"))
	err := cmd.Wait()
	master.Close()
	<-done

	if exitCode(err) != 3 {
		t.Errorf("exit %d, output:\n%s", exitCode(err), out.String())
	}
	if strings.Contains(out.String(), "Cannot set tty process group") {
		t.Errorf("shell couldn't restore the terminal's process group:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "trapped INT") {
		t.Errorf("output:\n%s", out.String())
	}
}

const probeScript = `
import ctypes, errno, os, platform
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_ulong, ctypes.c_void_p]
nr = {"x86_64": (16, 101, 310), "aarch64": (29, 117, 270)}[platform.machine()]
def call(*args):
    return "ok" if libc.syscall(*args) != -1 else errno.errorcode[ctypes.get_errno()]
c = ctypes.c_char(b"x")
print("seccomp", [l.split()[1] for l in open("/proc/self/status") if l.startswith("Seccomp:")][0])
print("tiocsti", call(nr[0], 0, 0x5412, ctypes.addressof(c)))
print("tiocsti-high", call(nr[0], 0, (1 << 32) | 0x5412, ctypes.addressof(c)))
print("tioclinux", call(nr[0], 0, 0x541c, ctypes.addressof(c)))
print("tiocgwinsz", call(nr[0], 0, 0x5413, ctypes.addressof(ctypes.create_string_buffer(8))))
print("ptrace", call(nr[1], 0, 0, None))
print("process_vm_readv", call(nr[2], os.getpid(), 0, None))
try:
    os.unshare(os.CLONE_NEWUSER)
    print("userns ok")
except OSError as e:
    print("userns", errno.errorcode[e.errno])
`

func TestSandboxSeccomp(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	se.write(t, filepath.Join(se.proj, "probe.py"), probeScript)
	out, err := se.sbrt("--", "python3", "probe.py")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"seccomp 2", "tiocsti EPERM", "tiocsti-high EPERM", "tioclinux EPERM", "tiocgwinsz ENOTTY",
		"ptrace EPERM", "process_vm_readv EPERM", "userns ENOSPC",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestSandboxNetwork(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello from host")
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	url := "http://" + addr + "/"

	script := strings.Join([]string{
		`echo "plain: $(curl -sS --noproxy '' ` + url + ` 2>&1)"`,
		`echo "tunnel: $(curl -sS -p --noproxy '' ` + url + ` 2>&1)"`,
		`echo "other port: $(curl -sS --noproxy '' -o /dev/null -w '%{http_code}' http://127.0.0.1:1/ 2>&1)"`,
		`echo "unlisted: $(curl -sS https://example.com/ 2>&1)"`,
		`echo "wildcard+deny: $(curl -sS https://www.example.org/ 2>&1)"`,
		`echo "direct: $(curl -sS --noproxy '*' ` + url + ` 2>&1)"`,
		`echo "env: $HTTPS_PROXY"`,
	}, "; ")
	out, code := se.sh(t, script, "-a", "127.0.0.1:"+port, "-a", "*.example.org", "-x", "www.example.org")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{
		"plain: hello from host",
		"tunnel: hello from host",
		"other port: 403",
		"unlisted: curl: (", "wildcard+deny: curl: (",
		"direct: curl: (7)",
		"CONNECT tunnel failed, response 403",
		"env: http://127.0.0.1:3128",
		"sbrt: blocked 3 hosts:",
		"example.com:443", "www.example.org:443", "127.0.0.1:1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(se.home, ".sbrt", "run"))
	if len(entries) != 0 {
		t.Errorf("run dir not cleaned up: %v", entries)
	}
}

func TestSandboxNoNetwork(t *testing.T) {
	se := newSandboxEnv(t)
	out, _ := se.sh(t, `echo "proxy=[$HTTPS_PROXY]"; ls /run/sbrt`)
	if !strings.Contains(out, "proxy=[]") || strings.Contains(out, "proxy.sock") {
		t.Errorf("no allow list should mean no proxy at all:\n%s", out)
	}
}

func TestSandboxLogFiles(t *testing.T) {
	se := newSandboxEnv(t)
	logPath := filepath.Join(se.proj, "files.log")
	script := `PATH=/usr/bin:/bin; cat ~/notes; cat ~/.ssh/id_ed25519; cat ~/.sbrt/sbrt.hcl; cat /etc/shadow; ` +
		`cd src && touch new && ls .. > /dev/null; echo "fds: $(ls /proc/self/fd | tr '\n' ' ')"; exit 7`
	out, code := se.sh(t, script, "-v", "--trace-file", logPath)
	if code != 7 {
		t.Errorf("exit %d, want 7\n%s", code, out)
	}
	if strings.TrimSpace(lastLine(out, "fds: ")) != "fds: 0 1 2 3" {
		t.Errorf("the command should only inherit stdio (3 is ls's own fd):\n%s", out)
	}
	for _, want := range []string{"sbrt: ", "paths outside your grants:"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}

	fi, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("log mode %v, want 0600", fi.Mode().Perm())
	}
	log := traceText(t, logPath, "file")
	for _, want := range []string{
		" execve read /usr/bin/sh\n",
		" openat read " + filepath.Join(se.home, "notes") + "\n",
		" deny " + filepath.Join(se.home, ".ssh/id_ed25519") + "\n",
		" sbrt " + filepath.Join(se.home, ".sbrt/sbrt.hcl") + "\n",
		" outside /etc/shadow\n",
		" chdir write " + filepath.Join(se.proj, "src") + "\n",
		" openat write " + filepath.Join(se.proj, "src/new") + "\n",
		" openat write " + se.proj + "\n",
		" sandbox /proc/",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q", want)
		}
	}
	if t.Failed() {
		t.Logf("log:\n%s", log)
	}
}

func lastLine(out, prefix string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

func TestSandboxLogFilesIOUring(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	nr := map[string]string{"amd64": "425", "arm64": "425"}[runtime.GOARCH]
	script := `python3 -c 'import ctypes,errno; l=ctypes.CDLL(None,use_errno=True); ` +
		`r=l.syscall(` + nr + `,1,ctypes.create_string_buffer(120)); print("io_uring", errno.errorcode[ctypes.get_errno()] if r<0 else "ok")'`
	out, _ := se.sh(t, script)
	if !strings.Contains(out, "io_uring EPERM") {
		t.Errorf("io_uring_setup must fail while logging:\n%s", out)
	}
}

func TestSandboxLogProcs(t *testing.T) {
	se := newSandboxEnv(t)
	logPath := filepath.Join(se.proj, "procs.log")
	script := `PATH=/usr/bin:/bin; ls > /dev/null; (exit 3); sleep 10 & kill $!; wait; exit 5`
	out, code := se.sh(t, script, "-v", "--trace-file", logPath)
	if code != 5 {
		t.Errorf("exit %d, want 5\n%s", code, out)
	}
	if !strings.Contains(out, "sbrt: ran ") {
		t.Errorf("summary missing:\n%s", out)
	}
	fi, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("log mode %v, want 0600", fi.Mode().Perm())
	}

	b := traceText(t, logPath, "proc")
	lines := strings.Split(strings.TrimSpace(b), "\n")
	var shPid string
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) > 4 && f[3] == "exec" && f[4] == "/usr/bin/sh" {
			shPid = f[1]
		}
	}
	if shPid == "" {
		t.Fatalf("no exec of sh:\n%s", b)
	}
	log := b
	for _, want := range []string{
		" " + shPid + " 1 exec /usr/bin/sh [\"sh\",\"-c\",\"" + script + "\"] cwd=" + se.proj + "\n",
		" " + shPid + " exec /usr/bin/ls [\"ls\"] cwd=" + se.proj + "\n",
		" " + shPid + " exit status=0\n",
		" " + shPid + " exit status=3\n",
		" " + shPid + " 1 fork ",
		" " + shPid + " 1 signal kill sig=15 target=",
		" " + shPid + " 1 exit status=5\n",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q", want)
		}
	}
	if t.Failed() {
		t.Logf("log:\n%s", log)
	}
}

func TestSandboxLogProcsSkipsThreads(t *testing.T) {
	se := newSandboxEnv(t)
	logPath := filepath.Join(se.proj, "procs.log")
	script := `/run/sbrt/sbrt init -o - > /dev/null`
	if _, err := exec.LookPath("python3"); err == nil {
		script += `; python3 -c 'import threading; ts=[threading.Thread(target=lambda: None) for _ in range(4)]; [t.start() for t in ts]; [t.join() for t in ts]'`
	}
	if out, code := se.sh(t, script, "--trace-file", logPath); code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	b := traceText(t, logPath, "proc")
	for _, l := range strings.Split(strings.TrimSpace(b), "\n") {
		f := strings.Fields(l)
		if len(f) > 3 && f[3] == "fork" {
			for _, field := range f[4:] {
				if flags, ok := strings.CutPrefix(field, "flags="); ok {
					var v uint64
					fmt.Sscanf(flags, "0x%x", &v)
					if v&0x10000 != 0 {
						t.Errorf("thread creation logged as a fork: %s", l)
					}
				}
			}
		}
	}
	if !strings.Contains(b, " exec /run/sbrt/sbrt [\"/run/sbrt/sbrt\",\"init\",\"-o\",\"-\"]") {
		t.Errorf("exec of the Go program missing:\n%s", b)
	}
}

func TestSandboxTraceDefault(t *testing.T) {
	se := newSandboxEnv(t)
	if out, code := se.sh(t, `cat ~/notes; exit 4`); code != 4 || out != "notes" {
		t.Fatalf("exit %d\n%s", code, out)
	}
	paths, _ := filepath.Glob(filepath.Join(se.home, ".sbrt", "trace", "*.jsonl"))
	if len(paths) != 1 {
		t.Fatalf("trace files: %v", paths)
	}
	if fi, err := os.Stat(paths[0]); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("trace mode: %v %v", fi, err)
	}
	if files := traceText(t, paths[0], "file"); !strings.Contains(files, " openat read "+filepath.Join(se.home, "notes")+"\n") {
		t.Errorf("file records:\n%s", files)
	}
	if procs := traceText(t, paths[0], "proc"); !strings.Contains(procs, " exec /usr/bin/sh ") {
		t.Errorf("proc records:\n%s", procs)
	}
	events, err := jsonlog.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	first, last := events[0], events[len(events)-1]
	if first.Name != "sbrt.run.start" || last.Name != "sbrt.run.end" || last.Attrs["process.exit.code"] != int64(4) {
		t.Errorf("run records: %+v ... %+v", first, last)
	}

	if out, code := se.sh(t, `cat ~/notes`, "--no-trace"); code != 0 {
		t.Fatalf("--no-trace: exit %d\n%s", code, out)
	}
	if paths, _ := filepath.Glob(filepath.Join(se.home, ".sbrt", "trace", "*.jsonl")); len(paths) != 1 {
		t.Errorf("--no-trace wrote a trace: %v", paths)
	}
}

// traceText renders one type of trace record in the line format the old
// --log-files and --log-procs logs used, so assertions can match text.
func traceText(t *testing.T, path, typ string) string {
	t.Helper()
	events, err := jsonlog.ReadFile(path)
	if err != nil {
		t.Fatalf("malformed trace: %v", err)
	}
	var out strings.Builder
	for _, e := range events {
		a := e.Attrs
		str := func(k string) string { v, _ := a[k].(string); return v }
		num := func(k string) int64 { v, _ := a[k].(int64); return v }
		switch {
		case typ == "file" && e.Name == "sbrt.file":
			fmt.Fprintf(&out, "T %d %s %s %s\n", num("process.pid"), str("sbrt.syscall"), str("sbrt.file.class"), str("file.path"))
		case typ == "proc" && strings.HasPrefix(e.Name, "sbrt.proc."):
			event := strings.TrimPrefix(e.Name, "sbrt.proc.")
			var details string
			switch event {
			case "exec":
				argv := []string{}
				if vs, ok := a["process.command_args"].([]any); ok {
					for _, v := range vs {
						argv = append(argv, v.(string))
					}
				}
				var b strings.Builder
				enc := json.NewEncoder(&b)
				enc.SetEscapeHTML(false)
				enc.Encode(argv)
				details = fmt.Sprintf("%s %s cwd=%s", str("process.executable.path"), strings.TrimSpace(b.String()),
					str("process.working_directory"))
				if a["sbrt.argv.truncated"] == true {
					details += " truncated"
				}
			case "fork":
				details = str("sbrt.syscall")
				if f := num("sbrt.clone_flags"); f != 0 {
					details += fmt.Sprintf(" flags=%#x", uint64(f))
				}
			case "signal":
				details = fmt.Sprintf("%s sig=%d target=%d", str("sbrt.syscall"), num("sbrt.signal"), num("sbrt.signal.target"))
			case "exit":
				details = str("sbrt.exit_status")
			}
			fmt.Fprintf(&out, "T %d %d %s %s\n", num("process.pid"), num("process.parent_pid"), event, details)
		}
	}
	return out.String()
}
