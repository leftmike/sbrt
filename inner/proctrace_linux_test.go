package inner

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/leftmike/sbrt/seccomp"
)

type fakeMem struct {
	segs map[uint64][]byte
}

func (m *fakeMem) put(addr uint64, b []byte) { m.segs[addr] = b }

func (m *fakeMem) ReadAt(p []byte, off int64) (int, error) {
	a := uint64(off)
	for base, b := range m.segs {
		if a >= base && a < base+uint64(len(b)) {
			n := copy(p, b[a-base:])
			if n < len(p) {
				return n, errors.New("EIO")
			}
			return n, nil
		}
	}
	return 0, errors.New("EIO")
}

func ptrs(addrs ...uint64) []byte {
	b := make([]byte, 8*len(addrs))
	for i, a := range addrs {
		binary.LittleEndian.PutUint64(b[8*i:], a)
	}
	return b
}

func TestDecodeArgv(t *testing.T) {
	m := &fakeMem{segs: map[uint64][]byte{}}
	m.put(0x1000, ptrs(0x2000, 0x2010, 0x2020, 0))
	m.put(0x2000, []byte("git\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00push\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00a b\nc\x00"))
	m.put(0x3000, ptrs(0))
	m.put(0x4000, ptrs(0x2000, 0x9000, 0))
	m.put(0x5000, ptrs(0x2000))

	cases := []struct {
		name      string
		addr      uint64
		want      []string
		truncated bool
	}{
		{"normal", 0x1000, []string{"git", "push", "a b\nc"}, false},
		{"empty", 0x3000, nil, false},
		{"null array", 0, nil, false},
		{"string unmapped", 0x4000, []string{"git"}, true},
		{"array runs off the end", 0x5000, []string{"git"}, true},
		{"array unmapped", 0x8000, nil, true},
	}
	for _, c := range cases {
		argv, truncated := decodeArgv(m, c.addr)
		if strings.Join(argv, "|") != strings.Join(c.want, "|") || len(argv) != len(c.want) || truncated != c.truncated {
			t.Errorf("%s: %q truncated=%v, want %q truncated=%v", c.name, argv, truncated, c.want, c.truncated)
		}
	}
}

func TestDecodeEnv(t *testing.T) {
	m := &fakeMem{segs: map[uint64][]byte{}}
	str := uint64(0x100000)
	array := func(addr uint64, vars ...string) {
		var addrs []uint64
		for _, v := range vars {
			m.put(str, cstr(v))
			addrs = append(addrs, str)
			str += 0x10000
		}
		m.put(addr, ptrs(append(addrs, 0)...))
	}
	long := strings.Repeat("x", 2*envVarMax)
	array(0x1000, "PATH=/bin", "LS_COLORS="+long, "CLAUDE_CODE_MESSAGING_TOKEN=secret", "CLAUDE_CODE_SESSION_ID=s=1",
		"CLAUDE_CODE_SESSION_ID=s2", "CODEX_THREAD_ID=t1", "NOVALUE", "")
	array(0x2000, "AI_AGENT="+long, "XAI_AGENT=a", "AI_AGENT_KEY=b", "ai_agent=c", "AI_AGENT")
	m.put(0x3000, ptrs(0x9, 0))
	array(0x4000, "AI_AGENT=")

	for _, c := range []struct {
		name string
		addr uint64
		want map[string]string
	}{
		{"listed among others", 0x1000, map[string]string{"CLAUDE_CODE_SESSION_ID": "s=1", "CODEX_THREAD_ID": "t1"}},
		{"too long or only similar", 0x2000, nil},
		{"unmapped string", 0x3000, nil},
		{"empty value", 0x4000, map[string]string{"AI_AGENT": ""}},
		{"null", 0, nil},
		{"unmapped", 0x8000, nil},
	} {
		if got := decodeEnv(m, c.addr); !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDecodeArgvCap(t *testing.T) {
	m := &fakeMem{segs: map[uint64][]byte{}}
	big := bytes.Repeat([]byte("x"), 30000)
	m.put(0x100000, append(append([]byte{}, big...), 0))
	m.put(0x1000, ptrs(0x100000, 0x100000, 0x100000, 0))
	argv, truncated := decodeArgv(m, 0x1000)
	if len(argv) != 2 || !truncated {
		t.Errorf("three 30 KB args: kept %d, truncated=%v; want 2 and truncated", len(argv), truncated)
	}

	n := 100000
	addrs := make([]uint64, n+1)
	for i := 0; i < n; i++ {
		addrs[i] = 0x200000
	}
	m.put(0x200000, []byte{0})
	m.put(0x1000000, ptrs(addrs...))
	argv, truncated = decodeArgv(m, 0x1000000)
	if !truncated || len(argv) > argvMax/9 {
		t.Errorf("%d empty args: kept %d, truncated=%v; the cap must bound them too", n, len(argv), truncated)
	}
}

func TestCloneIsThread(t *testing.T) {
	cases := map[uint64]bool{
		0x3d0f00:  true,
		0x10000:   true,
		0x1200011: false,
		0x11:      false,
		0:         false,
	}
	for flags, want := range cases {
		if got := cloneIsThread(flags); got != want {
			t.Errorf("cloneIsThread(%#x) = %v, want %v", flags, got, want)
		}
	}
	m := &fakeMem{segs: map[uint64][]byte{0x1000: ptrs(0x3d0f00)}}
	if v, err := decodeUint64(m, 0x1000); err != nil || v != 0x3d0f00 {
		t.Errorf("decodeUint64: %#x %v", v, err)
	}
	if _, err := decodeUint64(m, 0x2000); err == nil {
		t.Error("decodeUint64 of unmapped memory should fail")
	}
}

func procTable(t *testing.T, name string) seccomp.Proc {
	t.Helper()
	procs, err := seccomp.ProcSyscalls(runtime.GOARCH)
	if err != nil {
		t.Skip(err)
	}
	for _, p := range procs {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no %s in the table", name)
	return seccomp.Proc{}
}

func cstr(s string) []byte { return append([]byte(s), 0) }

func TestProcRecordFromOwnMemory(t *testing.T) {
	pid := uint32(os.Getpid())

	threadFlags := uint64(0x3d0f00)
	procFlags := uint64(0x1200011)
	clone3 := procTable(t, "clone3")
	if _, ok := procRecord(pid, [6]uint64{uint64(uintptr(unsafe.Pointer(&threadFlags)))}, clone3); ok {
		t.Error("clone3 creating a thread must not be logged")
	}
	rec, ok := procRecord(pid, [6]uint64{uint64(uintptr(unsafe.Pointer(&procFlags)))}, clone3)
	if !ok || rec.Event != "fork" || rec.Flags != procFlags || rec.Pid != pid || rec.PPid != uint32(os.Getppid()) {
		t.Errorf("clone3 creating a process: %+v %v", rec, ok)
	}

	path, a0, a1 := cstr("/usr/bin/git"), cstr("git"), cstr("push")
	argv := []uint64{uint64(uintptr(unsafe.Pointer(&a0[0]))), uint64(uintptr(unsafe.Pointer(&a1[0]))), 0}
	execve := procTable(t, "execve")
	var args [6]uint64
	args[execve.Path.Path] = uint64(uintptr(unsafe.Pointer(&path[0])))
	args[execve.Argv] = uint64(uintptr(unsafe.Pointer(&argv[0])))
	e0, e1 := cstr("SECRET=x"), cstr("CODEX_THREAD_ID=t1")
	envp := []uint64{uint64(uintptr(unsafe.Pointer(&e0[0]))), uint64(uintptr(unsafe.Pointer(&e1[0]))), 0}
	args[2] = uint64(uintptr(unsafe.Pointer(&envp[0])))
	rec, ok = procRecord(pid, args, execve)
	cwd, _ := os.Getwd()
	if !ok || rec.Path != "/usr/bin/git" || strings.Join(rec.Argv, " ") != "git push" || rec.Cwd != cwd {
		t.Errorf("execve: %+v %v", rec, ok)
	}
	if !maps.Equal(rec.Env, map[string]string{"CODEX_THREAD_ID": "t1"}) {
		t.Errorf("execve environment: %v", rec.Env)
	}
	runtime.KeepAlive(e0)
	runtime.KeepAlive(e1)
	runtime.KeepAlive(envp)
	runtime.KeepAlive(path)
	runtime.KeepAlive(a0)
	runtime.KeepAlive(a1)
	runtime.KeepAlive(argv)
	runtime.KeepAlive(threadFlags)
	runtime.KeepAlive(procFlags)

	kill := procTable(t, "kill")
	for _, c := range []struct {
		args [6]uint64
		ok   bool
	}{
		{[6]uint64{uint64(pid), 15}, false},
		{[6]uint64{1234567, 0}, false},
		{[6]uint64{1234567, 15}, true},
	} {
		if _, ok := procRecord(pid, c.args, kill); ok != c.ok {
			t.Errorf("kill(%d, %d): logged=%v, want %v", c.args[0], c.args[1], ok, c.ok)
		}
	}
	tgkill := procTable(t, "tgkill")
	if _, ok := procRecord(pid, [6]uint64{uint64(pid), uint64(unix.Gettid()), 23}, tgkill); ok {
		t.Error("tgkill to the caller's own thread group (Go preemption) must not be logged")
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func waitFor(t *testing.T, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func TestExitLoggedOnceWhateverTheOrder(t *testing.T) {
	out := &syncBuffer{}
	tr, err := newTracer(out, false, true, -1)
	if err != nil {
		t.Fatal(err)
	}
	start := func(sig bool) *exec.Cmd {
		t.Helper()
		script := "sleep 0.1; exit 3"
		if sig {
			script = "sleep 0.1; kill -9 $$"
		}
		cmd := exec.Command("sh", "-c", script)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	lines := func(pid int) []string {
		var l []string
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if strings.Contains(line, `"pid":`+strconv.Itoa(pid)+`,`) && strings.Contains(line, `"event":"exit"`) {
				l = append(l, line)
			}
		}
		return l
	}

	a := start(false)
	tr.watch(uint32(a.Process.Pid), 1)
	if !waitFor(t, func() bool { return len(lines(a.Process.Pid)) > 0 }) {
		t.Fatal("pidfd exit not reported")
	}
	a.Wait()
	if l := lines(a.Process.Pid); len(l) != 1 || !strings.Contains(l[0], `"status":"status=3"`) {
		t.Errorf("exit seen only by the pidfd watcher: %v", l)
	}

	b := start(true)
	tr.watch(uint32(b.Process.Pid), 1)
	if !waitFor(t, func() bool { return len(lines(b.Process.Pid)) > 0 }) {
		t.Fatal("pidfd exit not reported")
	}
	b.Wait()
	if l := lines(b.Process.Pid); len(l) != 1 || !strings.Contains(l[0], `"status":"signal=9"`) {
		t.Errorf("death by signal: %v", l)
	}

	c := start(false)
	st, ok := readStat(uint32(c.Process.Pid))
	if !ok {
		t.Fatal("no stat for a running process")
	}
	tr.logExit(uint32(c.Process.Pid), 1, st.start, "status=3")
	tr.watch(uint32(c.Process.Pid), 1)
	c.Wait()
	time.Sleep(200 * time.Millisecond)
	if l := lines(c.Process.Pid); len(l) != 1 {
		t.Errorf("the wait trap already logged it, so the pidfd watcher must not log it again: %v", l)
	}
	tr.logExit(uint32(c.Process.Pid), 1, st.start+1, "status=4")
	if l := lines(c.Process.Pid); len(l) != 2 {
		t.Errorf("a recycled pid is a new process and gets its own exit: %v", l)
	}

	tr.command = 424242
	tr.commandExited(syscall.WaitStatus(3 << 8))
	tr.commandExited(syscall.WaitStatus(9))
	if l := lines(424242); len(l) != 2 || !strings.Contains(l[0], `"status":"status=3"`) ||
		!strings.Contains(l[1], `"status":"signal=9"`) {
		t.Errorf("__inner's wait4 reports the command's own exit: %v", l)
	}
}

func TestStringLimits(t *testing.T) {
	m := &fakeMem{segs: map[uint64][]byte{}}
	long := bytes.Repeat([]byte("p"), pathMax+1)
	m.put(0x10000, append(append([]byte{}, long...), 0))
	m.put(0x20000, append(bytes.Repeat([]byte("q"), pathMax), 0))
	if _, err := readCString(m, 0x10000); !errors.Is(err, errTooLong) {
		t.Errorf("a path over PATH_MAX: %v", err)
	}
	if s, err := readCString(m, 0x20000); err != nil || len(s) != pathMax {
		t.Errorf("a path of exactly PATH_MAX: %d %v", len(s), err)
	}

	m.put(0x100000, append(bytes.Repeat([]byte("a"), 100000), 0))
	m.put(0x300000, cstr("sh"))
	m.put(0x1000, ptrs(0x300000, 0x100000, 0))
	argv, truncated := decodeArgv(m, 0x1000)
	if len(argv) != 1 || argv[0] != "sh" || !truncated {
		t.Errorf("a 100 KB argument over the cap: kept %d args, truncated=%v; want just sh and truncated", len(argv), truncated)
	}
}
