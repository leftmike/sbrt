package seccomp

import (
	"fmt"
	"sort"
)

const (
	seccompRetUserNotif = 0x7fc00000
	CWD                 = -1
)

// PathArg locates a path argument and the directory fd it is relative to (CWD for none).
type PathArg struct {
	Dirfd int
	Path  int
}

type Traced struct {
	Name  string
	Paths []PathArg
}

func p(path int) []PathArg         { return []PathArg{{CWD, path}} }
func at(dirfd, path int) []PathArg { return []PathArg{{dirfd, path}} }
func two(a, b PathArg) []PathArg   { return []PathArg{a, b} }

// Proc describes a process-lifecycle syscall: argument indexes, -1 when absent.
type Proc struct {
	Name   string
	Event  string
	Path   PathArg
	Argv   int
	Flags  int
	Target int
	Sig    int
	PidFD  bool
	Clone3 bool
}

const (
	EventExec   = "exec"
	EventFork   = "fork"
	EventSignal = "signal"
	EventExit   = "exit"
	EventReap   = "reap"

	cloneThread = 0x10000
)

func exec(dirfd, path, argv int) Proc {
	name := "execve"
	if dirfd != CWD {
		name = "execveat"
	}
	return Proc{Name: name, Event: EventExec, Path: PathArg{dirfd, path}, Argv: argv, Flags: -1, Target: -1, Sig: -1}
}

func fork(name string, flags int) Proc {
	return Proc{Name: name, Event: EventFork, Argv: -1, Flags: flags, Target: -1, Sig: -1}
}

func reap(name string) Proc {
	return Proc{Name: name, Event: EventReap, Argv: -1, Flags: -1, Target: -1, Sig: -1}
}

func signal(name string, target, sig int) Proc {
	return Proc{Name: name, Event: EventSignal, Argv: -1, Flags: -1, Target: target, Sig: sig}
}

type traceTable struct {
	arch       uint32
	ioUringSet uint32
	clone      uint32
	syscalls   map[uint32]Traced
	procs      map[uint32]Proc
}

var traceX86_64 = traceTable{
	arch:       tableX86_64.arch,
	ioUringSet: 425,
	clone:      56,
	procs: map[uint32]Proc{
		56:  fork("clone", 0),
		57:  fork("fork", -1),
		58:  fork("vfork", -1),
		59:  exec(CWD, 0, 1),
		61:  reap("wait4"),
		62:  signal("kill", 0, 1),
		200: signal("tkill", 0, 1),
		234: signal("tgkill", 1, 2),
		247: reap("waitid"),
		322: exec(0, 1, 2),
		424: {Name: "pidfd_send_signal", Event: EventSignal, Argv: -1, Flags: -1, Target: 0, Sig: 1, PidFD: true},
		435: {Name: "clone3", Event: EventFork, Argv: -1, Flags: 0, Target: -1, Sig: -1, Clone3: true},
	},
	syscalls: map[uint32]Traced{
		2:   {"open", p(0)},
		4:   {"stat", p(0)},
		6:   {"lstat", p(0)},
		21:  {"access", p(0)},
		59:  {"execve", p(0)},
		76:  {"truncate", p(0)},
		80:  {"chdir", p(0)},
		82:  {"rename", two(PathArg{CWD, 0}, PathArg{CWD, 1})},
		83:  {"mkdir", p(0)},
		84:  {"rmdir", p(0)},
		85:  {"creat", p(0)},
		86:  {"link", two(PathArg{CWD, 0}, PathArg{CWD, 1})},
		87:  {"unlink", p(0)},
		88:  {"symlink", p(1)},
		89:  {"readlink", p(0)},
		90:  {"chmod", p(0)},
		92:  {"chown", p(0)},
		94:  {"lchown", p(0)},
		132: {"utime", p(0)},
		133: {"mknod", p(0)},
		235: {"utimes", p(0)},
		257: {"openat", at(0, 1)},
		258: {"mkdirat", at(0, 1)},
		259: {"mknodat", at(0, 1)},
		260: {"fchownat", at(0, 1)},
		261: {"futimesat", at(0, 1)},
		262: {"newfstatat", at(0, 1)},
		263: {"unlinkat", at(0, 1)},
		264: {"renameat", two(PathArg{0, 1}, PathArg{2, 3})},
		265: {"linkat", two(PathArg{0, 1}, PathArg{2, 3})},
		266: {"symlinkat", at(1, 2)},
		267: {"readlinkat", at(0, 1)},
		268: {"fchmodat", at(0, 1)},
		269: {"faccessat", at(0, 1)},
		280: {"utimensat", at(0, 1)},
		316: {"renameat2", two(PathArg{0, 1}, PathArg{2, 3})},
		322: {"execveat", at(0, 1)},
		332: {"statx", at(0, 1)},
		437: {"openat2", at(0, 1)},
		439: {"faccessat2", at(0, 1)},
		452: {"fchmodat2", at(0, 1)},
	},
}

var traceARM64 = traceTable{
	arch:       tableARM64.arch,
	ioUringSet: 425,
	clone:      220,
	procs: map[uint32]Proc{
		95:  reap("waitid"),
		129: signal("kill", 0, 1),
		130: signal("tkill", 0, 1),
		131: signal("tgkill", 1, 2),
		220: fork("clone", 0),
		221: exec(CWD, 0, 1),
		260: reap("wait4"),
		281: exec(0, 1, 2),
		424: {Name: "pidfd_send_signal", Event: EventSignal, Argv: -1, Flags: -1, Target: 0, Sig: 1, PidFD: true},
		435: {Name: "clone3", Event: EventFork, Argv: -1, Flags: 0, Target: -1, Sig: -1, Clone3: true},
	},
	syscalls: map[uint32]Traced{
		33:  {"mknodat", at(0, 1)},
		34:  {"mkdirat", at(0, 1)},
		35:  {"unlinkat", at(0, 1)},
		36:  {"symlinkat", at(1, 2)},
		37:  {"linkat", two(PathArg{0, 1}, PathArg{2, 3})},
		45:  {"truncate", p(0)},
		48:  {"faccessat", at(0, 1)},
		49:  {"chdir", p(0)},
		53:  {"fchmodat", at(0, 1)},
		54:  {"fchownat", at(0, 1)},
		56:  {"openat", at(0, 1)},
		78:  {"readlinkat", at(0, 1)},
		79:  {"newfstatat", at(0, 1)},
		88:  {"utimensat", at(0, 1)},
		221: {"execve", p(0)},
		276: {"renameat2", two(PathArg{0, 1}, PathArg{2, 3})},
		281: {"execveat", at(0, 1)},
		291: {"statx", at(0, 1)},
		437: {"openat2", at(0, 1)},
		439: {"faccessat2", at(0, 1)},
		452: {"fchmodat2", at(0, 1)},
	},
}

var traceTables = map[string]traceTable{
	"amd64": traceX86_64,
	"arm64": traceARM64,
}

func TracedSyscalls(goarch string) (map[uint32]Traced, error) {
	t, ok := traceTables[goarch]
	if !ok {
		return nil, fmt.Errorf("seccomp: unsupported architecture %s", goarch)
	}
	return t.syscalls, nil
}

func ProcSyscalls(goarch string) (map[uint32]Proc, error) {
	t, ok := traceTables[goarch]
	if !ok {
		return nil, fmt.Errorf("seccomp: unsupported architecture %s", goarch)
	}
	return t.procs, nil
}

// Trace returns a filter that sends traced syscalls to the listener. With files,
// io_uring is refused because it bypasses seccomp; foreign-arch syscalls always
// are, since their numbers aren't in the tables. clone creating a thread is
// let through in BPF; clone3 keeps its flags in memory, so __inner checks those.
func Trace(goarch string, files, procs bool) ([]byte, error) {
	t, ok := traceTables[goarch]
	if !ok {
		return nil, fmt.Errorf("seccomp: unsupported architecture %s", goarch)
	}
	nrs := map[uint32]bool{}
	if files {
		for nr := range t.syscalls {
			nrs[nr] = true
		}
	}
	if procs {
		for nr := range t.procs {
			nrs[nr] = true
		}
	}

	var prog []insn
	emit := func(i insn) { prog = append(prog, i) }
	label := func(name string) { prog = append(prog, insn{label: name}) }

	emit(insn{code: bpfLdAbsW, k: offArch})
	emit(insn{code: bpfJeqK, k: t.arch, jt: "native"})
	emit(insn{code: bpfRetK, k: seccompRetErrno | errnoENOSYS})

	label("native")
	emit(insn{code: bpfLdAbsW, k: offNr})
	if files {
		emit(insn{code: bpfJeqK, k: t.ioUringSet, jt: "deny"})
	}
	if procs {
		emit(insn{code: bpfJeqK, k: t.clone, jt: "clone"})
	}
	for _, nr := range sortedNrs(nrs) {
		if procs && nr == t.clone {
			continue
		}
		emit(insn{code: bpfJeqK, k: nr, jt: "notify"})
	}
	emit(insn{code: bpfRetK, k: seccompRetAllow})
	if procs {
		label("clone")
		emit(insn{code: bpfLdAbsW, k: offArg0Low})
		emit(insn{code: bpfJsetK, k: cloneThread, jt: "thread", jf: "notify"})
		label("thread")
		emit(insn{code: bpfRetK, k: seccompRetAllow})
	}
	label("notify")
	emit(insn{code: bpfRetK, k: seccompRetUserNotif})
	label("deny")
	emit(insn{code: bpfRetK, k: seccompRetErrno | errnoEPERM})

	return assemble(prog)
}

func sortedNrs(m map[uint32]bool) []uint32 {
	keys := make([]uint32, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}
