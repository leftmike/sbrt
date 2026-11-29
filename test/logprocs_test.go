//go:build linux

package test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type procLine struct {
	pid, ppid, event, rest string
}

func readProcLog(t *testing.T, path string) []procLine {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var lines []procLine
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.SplitN(l, " ", 5)
		if len(f) < 4 {
			t.Fatalf("malformed line %q", l)
		}
		pl := procLine{pid: f[1], ppid: f[2], event: f[3]}
		if len(f) == 5 {
			pl.rest = f[4]
		}
		lines = append(lines, pl)
	}
	return lines
}

func findProc(lines []procLine, event, prefix string) (procLine, bool) {
	for _, l := range lines {
		if l.event == event && strings.HasPrefix(l.rest, prefix) {
			return l, true
		}
	}
	return procLine{}, false
}

func exitOf(lines []procLine, pid string) []procLine {
	var exits []procLine
	for _, l := range lines {
		if l.event == "exit" && l.pid == pid {
			exits = append(exits, l)
		}
	}
	return exits
}

func dumpOnFail(t *testing.T, path string) {
	if t.Failed() {
		b, _ := os.ReadFile(path)
		t.Logf("log:\n%s", b)
	}
}

func TestSandboxLogProcsPlanScript(t *testing.T) {
	se := newSandboxEnv(t)
	script := `ls; sleep 0.1 & kill $!`
	for i := 0; i < 30; i++ {
		logPath := filepath.Join(se.home, "procs.log")
		os.Remove(logPath)
		out, code := se.sh(t, script, "-e", "PATH=/usr/bin:/bin", "--log-procs", logPath)
		if code != 0 {
			t.Fatalf("run %d: exit %d, want 0: logging changed the command's exit code\n%s", i, code, out)
		}
		if fi, err := os.Stat(logPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("log mode: %v %v", fi, err)
		}
		lines := readProcLog(t, logPath)

		sh, ok := findProc(lines, "exec", `/usr/bin/sh ["sh","-c","`+script+`"] cwd=`+se.proj)
		if !ok || sh.ppid != "1" {
			t.Fatalf("run %d: no exec of sh by __inner", i)
		}
		ls, ok := findProc(lines, "exec", `/usr/bin/ls ["ls"] cwd=`+se.proj)
		if !ok || ls.ppid != sh.pid {
			t.Errorf("run %d: ls should be exec'd with sh as its parent: %+v", i, ls)
		}
		if e := exitOf(lines, ls.pid); len(e) != 1 || e[0].rest != "status=0" || e[0].ppid != sh.pid {
			t.Errorf("run %d: ls exit: %+v", i, e)
		}
		forks := 0
		for _, l := range lines {
			if l.event == "fork" {
				forks++
				if l.pid != sh.pid || l.ppid != "1" {
					t.Errorf("run %d: fork from the wrong process: %+v", i, l)
				}
			}
		}
		if forks != 2 {
			t.Errorf("run %d: %d forks, want 2 (ls and the background sleep)", i, forks)
		}
		sig, ok := findProc(lines, "signal", "kill sig=15 target=")
		if !ok || sig.pid != sh.pid {
			t.Errorf("run %d: no SIGTERM from sh", i)
		}
		target := strings.TrimPrefix(sig.rest, "kill sig=15 target=")
		if target == ls.pid || target == sh.pid {
			t.Errorf("run %d: the kill should target the background sleep, not %s", i, target)
		}
		for _, e := range exitOf(lines, target) {
			if e.rest != "signal=15" || e.ppid != sh.pid {
				t.Errorf("run %d: the killed sleep's exit: %+v", i, e)
			}
		}
		if e := exitOf(lines, sh.pid); len(e) != 1 || e[0].rest != "status=0" {
			t.Errorf("run %d: sh exit: %+v", i, e)
		}
		for _, l := range lines {
			if l.event == "exit" && l.rest == "?" {
				t.Errorf("run %d: an exit status was lost: %+v", i, l)
			}
		}
		dumpOnFail(t, logPath)
		if t.Failed() {
			return
		}
	}
}

func TestSandboxLogProcsExits(t *testing.T) {
	se := newSandboxEnv(t)
	if err := os.MkdirAll(filepath.Join(se.proj, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(se.home, "procs.log")
	script := strings.Join([]string{
		`(exit 3)`,
		`sh -c 'kill -9 $$'`,
		`sleep 5 & kill $!; wait $!`,
		`sh -c 'sh -c "exit 4"'`,
		`(cd sub && /bin/echo "a b" "" 'q"x' é > /dev/null)`,
		`/nonexistent 2>/dev/null`,
		`kill -0 $$`,
		`/bin/true $(head -c 70000 /dev/zero | tr '\0' a)`,
		`exit 6`,
	}, "; ")
	out, code := se.sh(t, script, "-e", "PATH=/usr/bin:/bin", "--log-procs", logPath)
	if code != 6 {
		t.Fatalf("exit %d, want 6\n%s", code, out)
	}
	lines := readProcLog(t, logPath)
	defer dumpOnFail(t, logPath)

	sh, ok := findProc(lines, "exec", `/usr/bin/sh ["sh","-c",`)
	if !ok {
		t.Fatal("no exec of sh")
	}
	statuses := map[string]int{}
	for _, l := range lines {
		if l.event == "exit" {
			statuses[l.rest]++
			if l.rest == "?" {
				t.Errorf("lost exit status: %+v", l)
			}
		}
	}
	for status, n := range map[string]int{"status=3": 1, "signal=9": 1, "signal=15": 1, "status=4": 2,
		"status=127": 1, "status=6": 1} {
		if statuses[status] != n {
			t.Errorf("%d exits with %s, want %d: %v", statuses[status], status, n, statuses)
		}
	}

	if sig, ok := findProc(lines, "signal", "kill sig=15 target="); !ok {
		t.Error("no SIGTERM to the background sleep")
	} else if e := exitOf(lines, strings.TrimPrefix(sig.rest, "kill sig=15 target=")); len(e) != 1 ||
		e[0].rest != "signal=15" || e[0].ppid != sh.pid {
		t.Errorf("the killed sleep, reaped by wait: %+v", e)
	}

	outer, ok := findProc(lines, "exec", `/usr/bin/sh ["sh","-c","sh -c \"exit 4\""]`)
	inner, ok2 := findProc(lines, "exec", `/usr/bin/sh ["sh","-c","exit 4"]`)
	if !ok || !ok2 || outer.ppid != sh.pid || inner.ppid != outer.pid {
		t.Errorf("grandchild should link to its parent: outer %+v, inner %+v", outer, inner)
	} else if e := exitOf(lines, inner.pid); len(e) != 1 || e[0].ppid != outer.pid {
		t.Errorf("grandchild exit: %+v", e)
	}

	if _, ok := findProc(lines, "exec", `/bin/echo ["/bin/echo","a b","","q\"x","é"] cwd=`+se.proj+"/sub"); !ok {
		t.Error("exec with escaped argv in the subshell's cwd missing")
	}
	if l, ok := findProc(lines, "exec", `/nonexistent ["/nonexistent"]`); !ok {
		t.Error("a failed exec should still be logged")
	} else if e := exitOf(lines, l.pid); len(e) != 1 || e[0].rest != "status=127" {
		t.Errorf("failed exec exit: %+v", e)
	}
	if _, ok := findProc(lines, "exec", `/bin/true ["/bin/true"] cwd=`+se.proj+" truncated"); !ok {
		t.Error("a 70000-byte argument should be cut off and marked truncated")
	}
	for _, l := range lines {
		if l.event == "signal" && (strings.Contains(l.rest, "sig=0 ") || strings.Contains(l.rest, "sig=9 target="+l.pid)) {
			t.Errorf("liveness checks and self-signals should be skipped: %+v", l)
		}
	}
}

func TestSandboxLogProcsHeldWaits(t *testing.T) {
	se := newSandboxEnv(t)
	logPath := filepath.Join(se.home, "procs.log")

	start := time.Now()
	out, code := se.sh(t, `trap 'echo trapped' USR1; (sleep 0.2; kill -USR1 $$) & sleep 3 & wait $!; echo after`,
		"-e", "PATH=/usr/bin:/bin", "--log-procs", logPath)
	if code != 0 || !strings.Contains(out, "trapped\nafter") {
		t.Errorf("a trap should run while sh is blocked in wait: exit %d\n%s", code, out)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the wait wasn't interrupted by the trap: took %v", d)
	}

	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	script := `
import os, signal, sys, time
code = 4
for before in (True, False):
    pid = os.fork()
    if pid == 0:
        if not before:
            time.sleep(0.2)
        os.kill(os.getpid(), signal.SIGSTOP)
        time.sleep(0.2)
        os._exit(code)
    if before:
        time.sleep(0.2)
    _, st = os.waitpid(pid, os.WUNTRACED)
    print("stopped", os.WIFSTOPPED(st))
    os.kill(pid, signal.SIGCONT)
    _, st = os.waitpid(pid, os.WCONTINUED)
    if os.WIFCONTINUED(st):
        _, st = os.waitpid(pid, 0)
    print("exit", os.waitstatus_to_exitcode(st))
    code += 1
`
	se.write(t, filepath.Join(se.proj, "stop.py"), script)
	start = time.Now()
	out, err := se.sbrt("--log-procs", logPath, "--", "/usr/bin/python3", "-I", "stop.py")
	if err != nil || !strings.Contains(out, "stopped True\nexit 4\nstopped True\nexit 5") {
		t.Errorf("stops must reach a WUNTRACED wait, whether the child stops before or after the wait: %v\n%s", err, out)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
	var exits []string
	for _, l := range readProcLog(t, logPath) {
		if l.event == "exit" {
			exits = append(exits, l.rest)
		}
	}
	if strings.Join(exits, " ") != "status=4 status=5 status=0" {
		t.Errorf("the stopped children's exits should be exact: %v", exits)
	}
}

func TestSandboxLogProcsWaiters(t *testing.T) {
	se := newSandboxEnv(t)
	cases := map[string][]string{
		"bash": {"bash", "-c", `ls > /dev/null; (exit 3); bash -c 'kill -9 $$' 2>/dev/null; sleep 0.05 & wait; true`},
		"python": {"python3", "-c", `import subprocess as s
for a in (["true"], ["sh", "-c", "exit 3"], ["sh", "-c", "kill -9 $$"]): s.run(a)`},
		"go": {"/run/sbrt/sbrt", "init", "-o", "-"},
	}
	want := map[string][]string{
		"bash":   {"status=0", "status=3", "signal=9", "status=0", "status=0"},
		"python": {"status=0", "status=3", "signal=9", "status=0"},
		"go":     {"status=0"},
	}
	for name, argv := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := exec.LookPath(argv[0]); err != nil && !strings.HasPrefix(argv[0], "/") {
				t.Skipf("%s not installed", argv[0])
			}
			logPath := filepath.Join(se.home, name+".log")
			out, err := se.sbrt(append([]string{"-e", "PATH=/usr/bin:/bin", "--log-procs", logPath, "--"}, argv...)...)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			defer dumpOnFail(t, logPath)
			var got []string
			for _, l := range readProcLog(t, logPath) {
				if l.event == "exit" {
					got = append(got, l.rest)
				}
				if l.event == "fork" && name == "go" {
					t.Errorf("a multi-threaded Go program must log no forks: %+v", l)
				}
			}
			if strings.Join(got, " ") != strings.Join(want[name], " ") {
				t.Errorf("exits %v, want %v", got, want[name])
			}
		})
	}
}

func TestSandboxLogProcsPythonThreads(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	logPath := filepath.Join(se.home, "procs.log")
	out, err := se.sbrt("--log-procs", logPath, "--", "/usr/bin/python3", "-c",
		`import threading; ts=[threading.Thread(target=lambda: None) for _ in range(8)]; [t.start() for t in ts]; [t.join() for t in ts]`)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	defer dumpOnFail(t, logPath)
	for _, l := range readProcLog(t, logPath) {
		if l.event == "fork" {
			t.Errorf("thread creation (clone3) logged as a fork: %+v", l)
		}
	}
}
