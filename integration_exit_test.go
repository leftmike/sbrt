//go:build linux

package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSandboxExitCodeRange(t *testing.T) {
	se := newSandboxEnv(t)
	se.write(t, filepath.Join(se.proj, "noexec.sh"), "#!/bin/sh\necho hi\n")
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"sh", "-c", "exit 1"}, 1},
		{[]string{"sh", "-c", "exit 2"}, 2},
		{[]string{"sh", "-c", "exit 125"}, 125},
		{[]string{"sh", "-c", "exit 126"}, 126},
		{[]string{"sh", "-c", "exit 255"}, 255},
		{[]string{"sh", "-c", "exit 256"}, 0},
		{[]string{"bash", "-c", "exit -1"}, 255},
		{[]string{"sh", "-c", "kill -SEGV $$"}, 128 + int(syscall.SIGSEGV)},
		{[]string{"sh", "-c", "kill -ABRT $$"}, 128 + int(syscall.SIGABRT)},
		{[]string{"sh", "-c", "kill -INT $$"}, 128 + int(syscall.SIGINT)},
		{[]string{"sh", "-c", "yes | head -1 > /dev/null; kill -PIPE $$"}, 128 + int(syscall.SIGPIPE)},
		{[]string{"./noexec.sh"}, 126},
		{[]string{"./src"}, 126},
		{[]string{"no-such-command"}, 127},
	}
	if err := os.MkdirAll(filepath.Join(se.proj, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		out, err := se.sbrt(append([]string{"--"}, c.args...)...)
		if got := exitCode(err); got != c.want {
			t.Errorf("%v: exit %d, want %d\n%s", c.args, got, c.want, out)
		}
		if c.want == 125 && strings.Contains(out, "sbrt:") {
			t.Errorf("the command's own 125 must pass through without an sbrt message:\n%s", out)
		}
	}
}

func TestSandboxExitCodesWithEverythingOn(t *testing.T) {
	se := newSandboxEnv(t)
	flags := []string{"-a", "example.com:443", "--log-files", filepath.Join(se.proj, "f.log"),
		"--log-procs", filepath.Join(se.proj, "p.log")}
	for script, want := range map[string]int{
		"exit 0":           0,
		"exit 42":          42,
		"kill -TERM $$":    128 + int(syscall.SIGTERM),
		"kill -KILL $$":    128 + int(syscall.SIGKILL),
		"(exit 3); exit 9": 9,
	} {
		if out, code := se.sh(t, script, flags...); code != want {
			t.Errorf("%q with proxy and logs: exit %d, want %d\n%s", script, code, want, out)
		}
	}
}

func TestSandboxForwardedTermWithoutTrap(t *testing.T) {
	se := newSandboxEnv(t)
	cmd := se.command("--", "sh", "-c", "echo ready; exec sleep 30")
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
	cmd.Process.Signal(syscall.SIGTERM)
	if got := exitCode(cmd.Wait()); got != 128+int(syscall.SIGTERM) {
		t.Errorf("exit %d, want %d", got, 128+int(syscall.SIGTERM))
	}
}

func TestSandboxLeftoverProcessesDontDelayExit(t *testing.T) {
	se := newSandboxEnv(t)
	for _, script := range []string{
		"sleep 30 & exit 4",
		"setsid sh -c 'sleep 30' > /dev/null 2>&1 < /dev/null & exit 4",
		"nohup sleep 30 > /dev/null 2>&1 & exit 4",
	} {
		start := time.Now()
		out, code := se.sh(t, script)
		if code != 4 {
			t.Errorf("%q: exit %d, want 4\n%s", script, code, out)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%q: sbrt took %v; leftover processes must die with the sandbox", script, d)
		}
	}
}
