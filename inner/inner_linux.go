package inner

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	StoppedFD = 4
	ResumeFD  = 5

	Stopped          = 's'
	ResumeForeground = 'f'
	ResumeBackground = 'b'
)

func Main(args []string) int {
	jobControl := false
	if len(args) > 0 && args[0] == "--job-control" {
		jobControl = true
		args = args[1:]
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "sbrt: no command given")
		return 125
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "sbrt: %s: command not found\n", args[0])
		return 127
	}

	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP,
		syscall.SIGUSR1, syscall.SIGUSR2)

	attr := &os.ProcAttr{
		Env:   os.Environ(),
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
	}
	var stopped, resume *os.File
	if jobControl {
		attr.Sys = &syscall.SysProcAttr{Setpgid: true, Foreground: true, Ctty: 0}
		stopped = os.NewFile(StoppedFD, "stopped")
		resume = os.NewFile(ResumeFD, "resume")
	}
	proc, err := os.StartProcess(path, args, attr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sbrt: %s: %v\n", args[0], err)
		return 126
	}
	if jobControl {
		signal.Ignore(syscall.SIGTTOU)
	}

	go func() {
		for s := range sigs {
			if s == syscall.SIGINT || s == syscall.SIGQUIT {
				continue
			}
			proc.Signal(s)
		}
	}()

	waitOpts := 0
	if jobControl {
		waitOpts = syscall.WUNTRACED
	}
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, waitOpts, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "sbrt: wait: %v\n", err)
			return 125
		}
		if pid != proc.Pid {
			continue
		}
		if ws.Stopped() {
			relayStop(proc.Pid, stopped, resume)
			continue
		}
		if ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ws.ExitStatus()
	}
}

func relayStop(pgid int, stopped, resume *os.File) {
	if _, err := stopped.Write([]byte{Stopped}); err != nil {
		syscall.Kill(-pgid, syscall.SIGCONT)
		return
	}
	var b [1]byte
	if _, err := resume.Read(b[:]); err != nil {
		syscall.Kill(-pgid, syscall.SIGCONT)
		return
	}
	if b[0] == ResumeForeground {
		unix.IoctlSetPointerInt(0, unix.TIOCSPGRP, pgid)
	}
	syscall.Kill(-pgid, syscall.SIGCONT)
}
