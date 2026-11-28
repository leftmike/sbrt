//go:build linux

package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const ttyProbe = `
import ctypes, errno, fcntl, os, struct, termios
libc = ctypes.CDLL(None, use_errno=True)
libc.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]
def ioctl(fd, req, arg):
    if libc.ioctl(fd, req, arg) == 0:
        return "ok"
    return errno.errorcode[ctypes.get_errno()]
c = ctypes.c_char(b"X")
tty = os.open("/dev/tty", os.O_RDWR)
print("tiocsti-stdin", ioctl(0, termios.TIOCSTI, ctypes.addressof(c)))
print("tiocsti-devtty", ioctl(tty, termios.TIOCSTI, ctypes.addressof(c)))
print("tiocsti-high", ioctl(0, (1 << 32) | termios.TIOCSTI, ctypes.addressof(c)))
print("tioclinux", ioctl(0, 0x541C, ctypes.addressof(ctypes.c_char(b"\x06"))))
ws = ctypes.create_string_buffer(8)
print("tiocgwinsz", ioctl(0, termios.TIOCGWINSZ, ctypes.addressof(ws)))
print("tcgetattr", "ok" if termios.tcgetattr(0) else "fail")
pg = ctypes.c_int(0)
print("tiocgpgrp", ioctl(tty, termios.TIOCGPGRP, ctypes.addressof(pg)))
print("probe-done")
`

func TestSandboxTIOCSTIOnRealTerminal(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	se.write(t, filepath.Join(se.proj, "ttyprobe.py"), ttyProbe)
	master, slave := openPty(t)
	defer master.Close()

	cmd := se.command("--", "python3", "ttyprobe.py")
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
	err := cmd.Wait()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		master.Close()
		<-done
	}
	got := out.String()
	if err != nil || !strings.Contains(got, "probe-done") {
		t.Fatalf("probe failed: %v\n%s", err, got)
	}
	for _, want := range []string{
		"tiocsti-stdin EPERM", "tiocsti-devtty EPERM", "tiocsti-high EPERM", "tioclinux EPERM",
		"tiocgwinsz ok", "tcgetattr ok", "tiocgpgrp ok",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(strings.ReplaceAll(got, "tiocsti", ""), "X") {
		t.Errorf("an injected character reached the terminal:\n%q", got)
	}
	if v, _ := os.ReadFile("/proc/sys/dev/tty/legacy_tiocsti"); strings.TrimSpace(string(v)) == "0" {
		t.Log("dev.tty.legacy_tiocsti=0: the kernel also refuses TIOCSTI here, so this run can't tell it from the seccomp filter; seccomp/sandbox_test.go covers the filter itself")
	}
}
