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
		fmt.Fprintf(os.Stderr, "sbrt: tracing needs seccomp user notification (Linux 5.5 or newer): %v\n", errno)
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
	watched map[uint32]watchInfo
	pidfds  map[int32]watchInfo
	exited  map[procKey]bool
	epoll   int
}

type watchInfo struct {
	pid, ppid uint32
	start     uint64
}

// procKey names a process by pid and start time, so a recycled pid is a new process.
type procKey struct {
	pid   uint32
	start uint64
}

func newTracer(out io.Writer, files, procs bool, command int) (*tracer, error) {
	t := &tracer{enc: json.NewEncoder(out), command: command, watched: map[uint32]watchInfo{},
		pidfds: map[int32]watchInfo{}, exited: map[procKey]bool{}, epoll: -1}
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
			records = fileRecords(n.Pid, n.Data.Args, f)
		}
		if p, ok := t.procs[nr]; ok {
			if p.Event == seccomp.EventReap {
				if t.reapNow(listener, n, p) {
					continue
				}
			} else if rec, ok := procRecord(n.Pid, n.Data.Args, p); ok {
				records = append(records, rec)
			}
		}

		id := n.ID
		if ioctl(listener, unix.SECCOMP_IOCTL_NOTIF_ID_VALID, unsafe.Pointer(&id)) == 0 && len(records) > 0 {
			t.emit(records...)
			for _, r := range records {
				if r.Kind == KindProc {
					t.watch(r.Pid, r.PPid)
				}
				if r.Kind == KindProc && r.Event == seccomp.EventSignal && r.Target > 1 {
					t.watch(uint32(r.Target), parentPid(uint32(r.Target)))
				}
			}
		}
		respond(listener, n.ID)
	}
}

func respond(listener int, id uint64) {
	resp := seccompNotifResp{ID: id, Flags: unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE}
	ioctl(listener, unix.SECCOMP_IOCTL_NOTIF_SEND, unsafe.Pointer(&resp))
}

// reapNow handles wait4 and waitid. Children that are already zombies are
// logged before the call continues. A blocking wait whose children are all
// still running is held until one of them exits (or stops, with WUNTRACED),
// since the kernel would otherwise reap it with no notification. WCONTINUED
// waits aren't held, because a continue can't be seen in /proc. It returns true when
// the wait is held and the reply is left to holdWait.
func (t *tracer) reapNow(listener int, n seccompNotif, p seccomp.Proc) bool {
	waiter := threadGroup(n.Pid)
	if waiter == 0 {
		return false
	}
	kids, opts := waitable(waiter, n.Pid, n.Data.Args, p)
	untraced := opts&unix.WUNTRACED != 0
	hold := opts&(unix.WNOHANG|unix.WCONTINUED) == 0 && len(kids) > 0
	for _, k := range kids {
		if st, ok := readStat(k); !ok || st.zombie || untraced && st.stopped() {
			hold = false
			break
		}
	}
	if !hold {
		for _, k := range kids {
			awaitDying(k)
		}
		t.logZombieChildren(waiter)
		return false
	}
	go t.holdWait(listener, n.ID, waiter, n.Pid, n.Data.Args, p, untraced)
	return true
}

// awaitDying gives a child that is already exiting, or has a fatal signal
// pending, up to 100 ms to become a zombie, so that a non-blocking wait right
// after a kill doesn't reap it before it's logged.
func awaitDying(pid uint32) {
	st, ok := readStat(pid)
	if !ok || st.zombie || st.flags&pfExiting == 0 && !fatalPending(pid) {
		return
	}
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return
	}
	unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 100)
	unix.Close(fd)
}

const pfExiting = 0x4

// nonFatal are the signals whose default action is to ignore or stop.
const nonFatal = 1<<(unix.SIGCHLD-1) | 1<<(unix.SIGCONT-1) | 1<<(unix.SIGURG-1) | 1<<(unix.SIGWINCH-1) |
	1<<(unix.SIGSTOP-1) | 1<<(unix.SIGTSTP-1) | 1<<(unix.SIGTTIN-1) | 1<<(unix.SIGTTOU-1)

func fatalPending(pid uint32) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false
	}
	m := map[string]uint64{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			if n, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64); err == nil {
				m[k] = n
			}
		}
	}
	pending := (m["SigPnd"] | m["ShdPnd"]) &^ m["SigBlk"] &^ m["SigIgn"] &^ m["SigCgt"] &^ nonFatal
	return pending != 0
}

func (t *tracer) holdWait(listener int, id uint64, waiter, tid uint32, args [6]uint64, p seccomp.Proc,
	untraced bool) {
	defer respond(listener, id)
	for {
		kids, _ := waitable(waiter, tid, args, p)
		if len(kids) == 0 {
			return
		}
		var fds []unix.PollFd
		changed := false
		for _, k := range kids {
			st, ok := readStat(k)
			if !ok || st.zombie || untraced && st.stopped() {
				changed = true
				break
			}
			if fd, err := unix.PidfdOpen(int(k), 0); err == nil {
				fds = append(fds, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
			}
		}
		if !changed {
			unix.Poll(fds, 50)
		}
		for _, fd := range fds {
			unix.Close(int(fd.Fd))
		}
		if changed {
			t.logZombieChildren(waiter)
			return
		}
		valid := id
		if ioctl(listener, unix.SECCOMP_IOCTL_NOTIF_ID_VALID, unsafe.Pointer(&valid)) != 0 {
			return
		}
	}
}

// waitable lists the children a wait4 or waitid call would accept, and its options.
func waitable(waiter, tid uint32, args [6]uint64, p seccomp.Proc) ([]uint32, int) {
	want := int64(-1)
	var opts int
	switch p.Name {
	case "wait4":
		if pid := int32(args[0]); pid > 0 {
			want = int64(pid)
		}
		opts = int(int32(args[2]))
	case "waitid":
		switch args[0] {
		case unix.P_PID:
			want = int64(int32(args[1]))
		case unix.P_PIDFD:
			target, ok := pidfdTarget(tid, int32(args[1]))
			if !ok {
				return nil, opts
			}
			want = int64(target)
		}
		opts = int(int32(args[3]))
	}
	kids := children(waiter)
	if want < 0 {
		return kids, opts
	}
	for _, k := range kids {
		if int64(k) == want {
			return []uint32{k}, opts
		}
	}
	return nil, opts
}

func fileRecords(tid uint32, args [6]uint64, f seccomp.Traced) []Record {
	pid := threadGroup(tid)
	if pid == 0 {
		return nil
	}
	access, flags := fileAccess(tid, args, f)
	var records []Record
	for i, pa := range f.Paths {
		path, ok := resolvePath(tid, args, pa)
		if !ok {
			continue
		}
		rec := Record{Kind: KindFile, Pid: pid, Syscall: f.Name, Path: path, Access: access, OpenFlags: flags}
		if len(f.Paths) == 2 {
			rec.Role = [2]string{"from", "to"}[i]
		}
		records = append(records, rec)
	}
	return records
}

func fileAccess(pid uint32, args [6]uint64, f seccomp.Traced) (string, *uint64) {
	arg, inMemory, ok := f.OpenFlags()
	if !ok {
		return f.Access, nil
	}
	flags := uint64(uint32(args[arg]))
	if inMemory {
		var err error
		if flags, err = readUint64(pid, args[arg]); err != nil {
			return seccomp.AccessOther, nil
		}
	}
	return seccomp.OpenAccess(flags), &flags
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
		rec.Env = readEnv(tid, args[p.Argv+1])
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
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return
	}
	st, ok := readStat(pid)
	t.mu.Lock()
	if w, seen := t.watched[pid]; !ok || st.zombie || seen && w.start == st.start {
		t.mu.Unlock()
		unix.Close(fd)
		return
	}
	w := watchInfo{pid: pid, ppid: ppid, start: st.start}
	t.watched[pid] = w
	t.pidfds[int32(fd)] = w
	t.mu.Unlock()

	ev := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(fd)}
	if unix.EpollCtl(t.epoll, unix.EPOLL_CTL_ADD, fd, &ev) != nil {
		t.mu.Lock()
		delete(t.pidfds, int32(fd))
		delete(t.watched, pid)
		t.mu.Unlock()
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
			unix.EpollCtl(t.epoll, unix.EPOLL_CTL_DEL, int(ev.Fd), nil)
			t.mu.Lock()
			w := t.pidfds[ev.Fd]
			delete(t.pidfds, ev.Fd)
			t.mu.Unlock()
			unix.Close(int(ev.Fd))
			status := "?"
			if st, ok := readStat(w.pid); ok && st.zombie && st.start == w.start && st.status != "" {
				status = st.status
			}
			t.logExit(w.pid, w.ppid, w.start, status)
			t.mu.Lock()
			if cur, ok := t.watched[w.pid]; ok && cur.start == w.start {
				delete(t.watched, w.pid)
			}
			t.mu.Unlock()
		}
	}
}

// logExit logs each process's exit once, whichever of the wait trap, the pidfd
// watcher and __inner's own reaping sees it first.
func (t *tracer) logExit(pid, ppid uint32, start uint64, status string) {
	k := procKey{pid, start}
	t.mu.Lock()
	if t.exited[k] {
		t.mu.Unlock()
		return
	}
	t.exited[k] = true
	if w, ok := t.watched[pid]; ok && w.start == start && ppid <= 1 {
		ppid = w.ppid
	}
	t.mu.Unlock()
	t.emit(Record{Kind: KindProc, Pid: pid, PPid: ppid, Event: seccomp.EventExit, Status: status})
}

func (t *tracer) logZombie(pid, ppid uint32) {
	if st, ok := readStat(pid); ok && st.zombie && st.status != "" {
		t.logExit(pid, ppid, st.start, st.status)
	}
}

// logZombieChildren runs before a wait4 or waitid continues, while the
// children it may reap are still zombies with their exit status in /proc.
func (t *tracer) logZombieChildren(pid uint32) {
	for _, c := range children(pid) {
		t.logZombie(c, pid)
	}
}

func children(pid uint32) []uint32 {
	var kids []uint32
	files, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", pid))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, c := range strings.Fields(string(b)) {
			if n, err := strconv.ParseUint(c, 10, 32); err == nil {
				kids = append(kids, uint32(n))
			}
		}
	}
	if len(files) > 0 {
		return kids
	}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		if n, err := strconv.ParseUint(e.Name(), 10, 32); err == nil {
			if st, ok := readStat(uint32(n)); ok && st.ppid == pid {
				kids = append(kids, uint32(n))
			}
		}
	}
	return kids
}

// peekChild waits for a child of __inner to change state without reaping it,
// so an orphan reparented to __inner is logged while it's still a zombie.
func (t *tracer) peekChild(stopped bool) (int, error) {
	var info unix.Siginfo
	opts := unix.WEXITED | unix.WNOWAIT
	if stopped {
		opts |= unix.WSTOPPED
	}
	if err := unix.Waitid(unix.P_ALL, 0, &info, opts, nil); err != nil {
		return -1, err
	}
	pid := siginfoPid(&info)
	if pid != t.command {
		t.logZombie(uint32(pid), 1)
	}
	return pid, nil
}

// drainOrphans logs and reaps orphans that are already zombies when the
// command exits, without waiting for the ones still running.
func (t *tracer) drainOrphans() {
	for {
		var info unix.Siginfo
		if unix.Waitid(unix.P_ALL, 0, &info, unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, nil) != nil {
			return
		}
		pid := siginfoPid(&info)
		if pid == 0 {
			return
		}
		t.logZombie(uint32(pid), 1)
		var ws syscall.WaitStatus
		syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
	}
}

func siginfoPid(info *unix.Siginfo) int {
	return int(*(*int32)(unsafe.Add(unsafe.Pointer(info), 16)))
}

func (t *tracer) commandExited(ws syscall.WaitStatus) {
	if t.procs == nil {
		return
	}
	t.emit(Record{Kind: KindProc, Pid: uint32(t.command), PPid: 1, Event: seccomp.EventExit, Status: formatStatus(ws)})
}

func formatStatus(ws syscall.WaitStatus) string {
	if ws.Signaled() {
		return "signal=" + strconv.Itoa(int(ws.Signal()))
	}
	return "status=" + strconv.Itoa(ws.ExitStatus())
}

type procStat struct {
	state  byte
	flags  uint64
	zombie bool
	ppid   uint32
	start  uint64
	status string
}

func (st procStat) stopped() bool { return st.state == 'T' || st.state == 't' }

// readStat parses /proc/<pid>/stat: state, ppid, start time and, for a
// zombie, the exit status (field 52), which is gone once it's reaped.
func readStat(pid uint32) (procStat, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return procStat{}, false
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return procStat{}, false
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 50 {
		return procStat{}, false
	}
	ppid, _ := strconv.ParseUint(f[1], 10, 32)
	start, _ := strconv.ParseUint(f[19], 10, 64)
	flags, _ := strconv.ParseUint(f[6], 10, 64)
	st := procStat{state: f[0][0], flags: flags, zombie: f[0] == "Z", ppid: uint32(ppid), start: start}
	if st.zombie {
		if code, err := strconv.Atoi(f[49]); err == nil {
			st.status = formatStatus(syscall.WaitStatus(code))
		}
	}
	return st, true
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

func threadGroup(tid uint32) uint32 {
	// Signal 0 only checks, and much faster than /proc, that tid is a main thread.
	if unix.Tgkill(int(tid), int(tid), 0) == nil {
		return tid
	}
	return statusField(tid, "Tgid")
}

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

// tracedEnv lists the only environment variables that are recorded. It isn't in
// the config because others, such as CLAUDE_CODE_MESSAGING_TOKEN, are secrets.
var tracedEnv = map[string]bool{
	"AI_AGENT":               true,
	"CLAUDE_CODE_SESSION_ID": true,
	"CODEX_THREAD_ID":        true,
}

const (
	envMax    = 4096
	envVarMax = 256
)

func readEnv(pid uint32, addr uint64) map[string]string {
	f, err := openMem(pid)
	if err != nil {
		return nil
	}
	defer f.Close()
	return decodeEnv(f, addr)
}

// decodeEnv picks the traced variables out of a NULL-terminated array of
// NAME=value pointers. Like getenv, it takes the first of any duplicates.
func decodeEnv(mem io.ReaderAt, addr uint64) map[string]string {
	if addr == 0 {
		return nil
	}
	env := map[string]string{}
	for i := 0; i < envMax && len(env) < len(tracedEnv); i++ {
		p, err := decodeUint64(mem, addr+uint64(8*i))
		if err != nil || p == 0 {
			break
		}
		s, err := readCStringMax(mem, p, envVarMax)
		if errors.Is(err, errTooLong) {
			continue
		}
		if err != nil {
			break
		}
		name, value, ok := strings.Cut(s, "=")
		if _, dup := env[name]; ok && !dup && tracedEnv[name] {
			env[name] = value
		}
	}
	return env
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
