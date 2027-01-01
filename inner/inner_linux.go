package inner

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	StoppedFD = 5
	ResumeFD  = 6

	Stopped          = 's'
	ResumeForeground = 'f'
	ResumeBackground = 'b'
)

func Main(args []string) int {
	// Otherwise the command could write to our fds through /proc/1/fd.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "sbrt: set_dumpable: %v\n", err)
		return 125
	}
	for fd := 3; fd <= LogFD; fd++ {
		unix.CloseOnExec(fd)
	}
	jobControl := false
	traceFiles := false
	traceProcs := false
	proxySocket := ""
flags:
	for len(args) > 0 {
		switch {
		case args[0] == "--job-control":
			jobControl = true
			args = args[1:]
		case args[0] == "--trace-files":
			traceFiles = true
			args = args[1:]
		case args[0] == "--trace-procs":
			traceProcs = true
			args = args[1:]
		case args[0] == "--proxy" && len(args) > 1:
			proxySocket = args[1]
			args = args[2:]
		case args[0] == "--":
			args = args[1:]
			break flags
		default:
			break flags
		}
	}
	if proxySocket != "" {
		if err := startBridge(proxySocket, traceFiles || traceProcs); err != nil {
			fmt.Fprintf(os.Stderr, "sbrt: proxy bridge: %v\n", err)
			return 125
		}
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "sbrt: no command given")
		return 125
	}
	path, err := exec.LookPath(args[0])
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "sbrt: %s: command not found\n", args[0])
		return 127
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "sbrt: %s: %v\n", args[0], errors.Unwrap(err))
		return 126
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
	startPath, startArgs := path, args
	var traceSock *os.File
	if traceFiles || traceProcs {
		self, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "sbrt: %v\n", err)
			return 125
		}
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sbrt: socketpair: %v\n", err)
			return 125
		}
		traceSock = os.NewFile(uintptr(pair[0]), "trace")
		child := os.NewFile(uintptr(pair[1]), "trace-child")
		attr.Files = append(attr.Files, child)
		startPath = self
		startArgs = []string{"sbrt", "__trace"}
		if traceFiles {
			startArgs = append(startArgs, "--files")
		}
		if traceProcs {
			startArgs = append(startArgs, "--procs")
		}
		startArgs = append(append(startArgs, path), args...)
	}
	proc, err := os.StartProcess(startPath, startArgs, attr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sbrt: %s: %v\n", args[0], err)
		return 126
	}
	var tr *tracer
	if traceSock != nil {
		attr.Files[3].Close()
		if listener, err := receiveListener(traceSock); err == nil {
			if tr, err = newTracer(os.NewFile(LogFD, "log"), traceFiles, traceProcs, proc.Pid); err == nil {
				go tr.serve(listener)
			}
		}
		traceSock.Close()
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
		wpid := -1
		if tr != nil && tr.procs != nil {
			p, err := tr.peekChild(jobControl)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if err == nil {
				wpid = p
			}
		}
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(wpid, &ws, waitOpts, nil)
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
		if tr != nil && tr.procs != nil {
			tr.drainOrphans()
			tr.commandExited(ws)
		}
		if ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ws.ExitStatus()
	}
}

func startBridge(socket string, tracing bool) error {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", ProxyPort))
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go relay(c, socket, tracing)
		}
	}()
	return nil
}

func relay(c net.Conn, socket string, tracing bool) {
	u, err := net.Dial("unix", socket)
	if err != nil {
		c.Close()
		return
	}
	if tracing {
		if _, err := u.Write(binary.BigEndian.AppendUint32(nil, clientPid(c))); err != nil {
			c.Close()
			u.Close()
			return
		}
	}
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(u, c)
	go pipe(c, u)
	<-done
	<-done
	c.Close()
	u.Close()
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
