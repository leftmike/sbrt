//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/leftmike/sbrt/policy"
)

var minBwrap = [2]int{0, 8}

type SetupError struct {
	Status int
	Hints  []string
}

func (e *SetupError) Error() string {
	msg := fmt.Sprintf("sandbox setup failed (bwrap exited with status %d)", e.Status)
	for _, h := range e.Hints {
		msg += "\n  " + h
	}
	return msg
}

type bwrap struct {
	path  string
	self  string
	stdio [3]*os.File
}

func New(stdin, stdout, stderr *os.File) (Sandbox, error) {
	path, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, errors.New("bwrap not found; install bubblewrap (e.g. apt install bubblewrap or dnf install bubblewrap)")
	}
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		return nil, fmt.Errorf("%s --version: %v", path, err)
	}
	if err := checkVersion(string(out)); err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return &bwrap{path: path, self: self, stdio: [3]*os.File{stdin, stdout, stderr}}, nil
}

func checkVersion(out string) error {
	fields := strings.Fields(out)
	if len(fields) != 2 || fields[0] != "bubblewrap" {
		return fmt.Errorf("unrecognized bwrap version: %q", strings.TrimSpace(out))
	}
	parts := strings.Split(fields[1], ".")
	var v [2]int
	for i := 0; i < 2; i++ {
		if i >= len(parts) {
			break
		}
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return fmt.Errorf("unrecognized bwrap version: %q", fields[1])
		}
		v[i] = n
	}
	if v[0] < minBwrap[0] || v[0] == minBwrap[0] && v[1] < minBwrap[1] {
		return fmt.Errorf("bwrap %s is too old; sbrt needs %d.%d or newer", fields[1], minBwrap[0], minBwrap[1])
	}
	return nil
}

func (b *bwrap) Run(ctx context.Context, p *policy.Policy, px ProxyEndpoint) (int, error) {
	args, err := BwrapArgs(p, Options{Self: b.self, StatusFD: 3})
	if err != nil {
		return 0, err
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		return 0, err
	}
	defer pr.Close()

	cmd := exec.CommandContext(ctx, b.path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = b.stdio[0], b.stdio[1], b.stdio[2]
	cmd.ExtraFiles = []*os.File{pw}
	cmd.Env = []string{}

	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT)
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)

	if err := cmd.Start(); err != nil {
		pw.Close()
		return 0, err
	}
	pw.Close()

	var childPid atomic.Int64
	exitCode := -1
	statusDone := make(chan struct{})
	go func() {
		defer close(statusDone)
		dec := json.NewDecoder(pr)
		for {
			var msg struct {
				ChildPid *int `json:"child-pid"`
				ExitCode *int `json:"exit-code"`
			}
			if err := dec.Decode(&msg); err != nil {
				return
			}
			if msg.ChildPid != nil {
				childPid.Store(int64(*msg.ChildPid))
			}
			if msg.ExitCode != nil {
				exitCode = *msg.ExitCode
			}
		}
	}()

	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()

	var waitErr error
loop:
	for {
		select {
		case s := <-sigs:
			if pid := childPid.Load(); pid > 0 {
				syscall.Kill(int(pid), s.(syscall.Signal))
			} else {
				cmd.Process.Signal(s)
			}
		case waitErr = <-waitDone:
			break loop
		}
	}
	<-statusDone

	if exitCode >= 0 {
		return exitCode, nil
	}
	var ee *exec.ExitError
	if !errors.As(waitErr, &ee) {
		return 0, waitErr
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return 0, &SetupError{Status: ee.ExitCode(), Hints: userNSHints()}
}

func readSysctl(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func userNSHints() []string {
	var hints []string
	if readSysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == "1" {
		hints = append(hints, "AppArmor restricts unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns=1);"+
			" make sure bwrap has an AppArmor profile that allows them, e.g. the one shipped with Ubuntu's bubblewrap package")
	}
	if readSysctl("/proc/sys/kernel/unprivileged_userns_clone") == "0" {
		hints = append(hints, "unprivileged user namespaces are disabled; set kernel.unprivileged_userns_clone=1")
	}
	if readSysctl("/proc/sys/user/max_user_namespaces") == "0" {
		hints = append(hints, "user namespaces are disabled; set user.max_user_namespaces to a non-zero value")
	}
	return hints
}
