package inner

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/leftmike/sbrt/seccomp"
)

const traceSockFD = 3

// TraceMain installs the trace filter on this thread, hands the listener to
// __inner, then execs the command: the filter applies to it and its children.
func TraceMain(args []string) int {
	files, procs := false, false
	for len(args) > 0 && (args[0] == "--files" || args[0] == "--procs") {
		files = files || args[0] == "--files"
		procs = procs || args[0] == "--procs"
		args = args[1:]
	}
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "sbrt: __trace: usage: __trace [--files] [--procs] PATH ARGV...")
		return 125
	}
	path, argv := args[0], args[1:]

	prog, err := seccomp.Trace(runtime.GOARCH, files, procs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sbrt: %v\n", err)
		return 125
	}

	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "sbrt: no_new_privs: %v\n", err)
		return 125
	}
	fprog := unix.SockFprog{
		Len:    uint16(len(prog) / 8),
		Filter: (*unix.SockFilter)(unsafe.Pointer(&prog[0])),
	}
	listener, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_NEW_LISTENER, uintptr(unsafe.Pointer(&fprog)))
	if errno != 0 {
		fmt.Fprintf(os.Stderr, "sbrt: logging needs seccomp user notification (Linux 5.5 or newer): %v\n", errno)
		return 125
	}
	if err := unix.Sendmsg(traceSockFD, []byte{0}, unix.UnixRights(int(listener)), nil, 0); err != nil {
		fmt.Fprintf(os.Stderr, "sbrt: sending the seccomp listener: %v\n", err)
		return 125
	}
	unix.Close(int(listener))
	unix.Close(traceSockFD)

	err = syscall.Exec(path, argv, os.Environ())
	fmt.Fprintf(os.Stderr, "sbrt: %s: %v\n", argv[0], err)
	return 126
}

func receiveListener(sock *os.File) (int, error) {
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(int(sock.Fd()), buf, oob, 0)
	if err != nil {
		return -1, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		return -1, errors.New("no seccomp listener received")
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return -1, errors.New("no seccomp listener received")
	}
	return fds[0], nil
}

type seccompData struct {
	Nr   int32
	Arch uint32
	IP   uint64
	Args [6]uint64
}

type seccompNotif struct {
	ID    uint64
	Pid   uint32
	Flags uint32
	Data  seccompData
}

type seccompNotifResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

func ioctl(fd int, req uint, arg unsafe.Pointer) syscall.Errno {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg))
	return errno
}

type tracer struct {
	files   map[uint32]seccomp.Traced
	procs   map[uint32]seccomp.Proc
	command int
	mu      sync.Mutex
	enc     *json.Encoder
	watched map[uint32]uint32
	exited  map[uint32]bool
	epoll   int
}

func newTracer(out io.Writer, files, procs bool, command int) (*tracer, error) {
	t := &tracer{enc: json.NewEncoder(out), command: command, watched: map[uint32]uint32{},
		exited: map[uint32]bool{}, epoll: -1}
	var err error
	if files {
		if t.files, err = seccomp.TracedSyscalls(runtime.GOARCH); err != nil {
			return nil, err
		}
	}
	if procs {
		if t.procs, err = seccomp.ProcSyscalls(runtime.GOARCH); err != nil {
			return nil, err
		}
		if t.epoll, err = unix.EpollCreate1(unix.EPOLL_CLOEXEC); err != nil {
			return nil, err
		}
		go t.watchExits()
	}
	return t, nil
}

func (t *tracer) emit(records ...Record) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range records {
		t.enc.Encode(r)
	}
}

func (t *tracer) serve(listener int) {
	for {
		var n seccompNotif
		switch errno := ioctl(listener, unix.SECCOMP_IOCTL_NOTIF_RECV, unsafe.Pointer(&n)); errno {
		case 0:
		case unix.EINTR, unix.ENOENT:
			continue
		default:
			return
		}

		nr := uint32(n.Data.Nr)
		var records []Record
		if f, ok := t.files[nr]; ok {
			for _, pa := range f.Paths {
				if path, ok := resolvePath(n.Pid, n.Data.Args, pa); ok {
					records = append(records, Record{Kind: KindFile, Pid: n.Pid, Syscall: f.Name, Path: path})
				}
			}
		}
		if p, ok := t.procs[nr]; ok {
			if rec, ok := procRecord(n.Pid, n.Data.Args, p); ok {
				records = append(records, rec)
			}
		}

		id := n.ID
		valid := ioctl(listener, unix.SECCOMP_IOCTL_NOTIF_ID_VALID, unsafe.Pointer(&id)) == 0
		resp := seccompNotifResp{ID: n.ID, Flags: unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE}
		ioctl(listener, unix.SECCOMP_IOCTL_NOTIF_SEND, unsafe.Pointer(&resp))

		if valid && len(records) > 0 {
			for _, r := range records {
				if r.Kind == KindProc && r.Event == seccomp.EventExit {
					t.mu.Lock()
					t.exited[r.Pid] = true
					t.mu.Unlock()
				}
			}
			t.emit(records...)
			for _, r := range records {
				if r.Kind == KindProc && r.Event != seccomp.EventExit {
					t.watch(r.Pid, r.PPid)
				}
			}
		}
	}
}

func procRecord(tid uint32, args [6]uint64, p seccomp.Proc) (Record, bool) {
	pid := threadGroup(tid)
	if pid == 0 {
		return Record{}, false
	}
	rec := Record{Kind: KindProc, Pid: pid, PPid: parentPid(pid), Syscall: p.Name, Event: p.Event}
	switch p.Event {
	case seccomp.EventExec:
		path, ok := resolvePath(tid, args, p.Path)
		if !ok {
			return rec, false
		}
		rec.Path = path
		rec.Argv, rec.Truncated = readArgv(tid, args[p.Argv])
		rec.Cwd, _ = os.Readlink(fmt.Sprintf("/proc/%d/cwd", tid))
	case seccomp.EventFork:
		if p.Clone3 {
			flags, err := readUint64(tid, args[p.Flags])
			if err != nil || cloneIsThread(flags) {
				return rec, false
			}
			rec.Flags = flags
		} else if p.Flags >= 0 {
			rec.Flags = args[p.Flags]
		}
	case seccomp.EventExit:
		rec.Status = "status=" + strconv.Itoa(int(args[p.Code]&0xff))
	case seccomp.EventSignal:
		rec.Signal = int(int32(args[p.Sig]))
		if p.PidFD {
			target, ok := pidfdTarget(tid, int32(args[p.Target]))
			if !ok {
				return rec, false
			}
			rec.Target = target
		} else {
			rec.Target = int32(args[p.Target])
		}
		if rec.Signal == 0 || selfSignal(pid, args, p, rec.Target) {
			return rec, false
		}
	}
	return rec, true
}

// selfSignal reports signals a process sends to itself: Go's preemption
// (tgkill SIGURG), raise and abort. They would bury the interesting ones.
func selfSignal(pid uint32, args [6]uint64, p seccomp.Proc, target int32) bool {
	switch p.Name {
	case "tgkill":
		return uint32(args[0]) == pid
	case "tkill":
		return target > 0 && threadGroup(uint32(target)) == pid
	}
	return target == int32(pid)
}

func (t *tracer) watch(pid, ppid uint32) {
	if int(pid) == t.command || t.epoll < 0 {
		return
	}
	t.mu.Lock()
	if _, ok := t.watched[pid]; ok {
		t.mu.Unlock()
		return
	}
	t.watched[pid] = ppid
	t.mu.Unlock()

	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return
	}
	ev := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(fd), Pad: int32(pid)}
	if unix.EpollCtl(t.epoll, unix.EPOLL_CTL_ADD, fd, &ev) != nil {
		unix.Close(fd)
	}
}

func (t *tracer) watchExits() {
	events := make([]unix.EpollEvent, 16)
	for {
		n, err := unix.EpollWait(t.epoll, events, -1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return
		}
		for _, ev := range events[:n] {
			pid := uint32(ev.Pad)
			unix.EpollCtl(t.epoll, unix.EPOLL_CTL_DEL, int(ev.Fd), nil)
			unix.Close(int(ev.Fd))
			t.mu.Lock()
			ppid := t.watched[pid]
			done := t.exited[pid]
			t.mu.Unlock()
			if !done {
				t.emit(Record{Kind: KindProc, Pid: pid, PPid: ppid, Event: "exit", Status: zombieStatus(pid)})
			}
		}
	}
}

func (t *tracer) commandExited(ws syscall.WaitStatus) {
	t.mu.Lock()
	done := t.exited[uint32(t.command)]
	t.mu.Unlock()
	if t.procs == nil || done && !ws.Signaled() {
		return
	}
	t.emit(Record{Kind: KindProc, Pid: uint32(t.command), PPid: 1, Event: "exit", Status: formatStatus(ws)})
}

func formatStatus(ws syscall.WaitStatus) string {
	if ws.Signaled() {
		return "signal=" + strconv.Itoa(int(ws.Signal()))
	}
	return "status=" + strconv.Itoa(ws.ExitStatus())
}

// zombieStatus reads the exit code from /proc/<pid>/stat (field 52) while the
// process is a zombie; once its parent has reaped it, the status is gone.
func zombieStatus(pid uint32) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "?"
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return "?"
	}
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) < 50 || fields[0] != "Z" {
		return "?"
	}
	code, err := strconv.Atoi(fields[49])
	if err != nil {
		return "?"
	}
	return formatStatus(syscall.WaitStatus(code))
}

func statusField(pid uint32, field string) uint32 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, field+":"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
			return uint32(n)
		}
	}
	return 0
}

func parentPid(pid uint32) uint32 { return statusField(pid, "PPid") }

func threadGroup(tid uint32) uint32 { return statusField(tid, "Tgid") }

func pidfdTarget(pid uint32, fd int32) (int32, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/fdinfo/%d", pid, fd))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Pid:"); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 32)
			return int32(n), err == nil
		}
	}
	return 0, false
}

const argvMax = 64 << 10

func openMem(pid uint32) (*os.File, error) {
	return os.Open("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/mem")
}

func readArgv(pid uint32, addr uint64) ([]string, bool) {
	f, err := openMem(pid)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	return decodeArgv(f, addr)
}

// decodeArgv reads a NULL-terminated array of string pointers. The cap counts
// each pointer and NUL too, so a flood of empty arguments is cut off as well.
func decodeArgv(mem io.ReaderAt, addr uint64) ([]string, bool) {
	if addr == 0 {
		return nil, false
	}
	var argv []string
	total := 0
	for i := 0; ; i++ {
		var ptr [8]byte
		if _, err := mem.ReadAt(ptr[:], int64(addr)+int64(8*i)); err != nil {
			return argv, true
		}
		p := binary.LittleEndian.Uint64(ptr[:])
		if p == 0 {
			return argv, false
		}
		s, err := readCStringMax(mem, p, argvMax-total-9)
		if err != nil {
			return argv, true
		}
		total += len(s) + 9
		argv = append(argv, s)
	}
}

func readUint64(pid uint32, addr uint64) (uint64, error) {
	f, err := openMem(pid)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return decodeUint64(f, addr)
}

func decodeUint64(mem io.ReaderAt, addr uint64) (uint64, error) {
	var b [8]byte
	if _, err := mem.ReadAt(b[:], int64(addr)); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b[:]), nil
}

func cloneIsThread(flags uint64) bool {
	return flags&unix.CLONE_THREAD != 0
}

func resolvePath(pid uint32, args [6]uint64, pa seccomp.PathArg) (string, bool) {
	addr := args[pa.Path]
	if addr == 0 {
		return "", false
	}
	path, err := readString(pid, addr)
	if err != nil || path == "" {
		return "", false
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path), true
	}
	base := fmt.Sprintf("/proc/%d/cwd", pid)
	if pa.Dirfd != seccomp.CWD {
		if dirfd := int32(args[pa.Dirfd]); dirfd != unix.AT_FDCWD {
			base = fmt.Sprintf("/proc/%d/fd/%d", pid, dirfd)
		}
	}
	dir, err := os.Readlink(base)
	if err != nil {
		return "", false
	}
	return filepath.Join(dir, path), true
}

func readString(pid uint32, addr uint64) (string, error) {
	f, err := openMem(pid)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readCString(f, addr)
}

const pathMax = 4096

var errTooLong = errors.New("string too long")

func readCString(f io.ReaderAt, addr uint64) (string, error) {
	return readCStringMax(f, addr, pathMax)
}

// readCStringMax reads a NUL-terminated string of at most max bytes.
func readCStringMax(f io.ReaderAt, addr uint64, max int) (string, error) {
	const page = 4096
	var buf []byte
	for len(buf) <= max {
		n := int(page - (addr+uint64(len(buf)))%page)
		chunk := make([]byte, n)
		got, err := f.ReadAt(chunk, int64(addr)+int64(len(buf)))
		if got == 0 {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		chunk = chunk[:got]
		for i, b := range chunk {
			if b == 0 {
				if len(buf)+i > max {
					return "", errTooLong
				}
				return string(append(buf, chunk[:i]...)), nil
			}
		}
		buf = append(buf, chunk...)
	}
	return "", errTooLong
}
