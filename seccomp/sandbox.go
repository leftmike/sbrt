package seccomp

import (
	"encoding/binary"
	"fmt"
)

const (
	bpfLdAbsW = 0x20
	bpfJeqK   = 0x15
	bpfJgeK   = 0x35
	bpfJsetK  = 0x45
	bpfRetK   = 0x06

	seccompRetAllow = 0x7fff0000
	seccompRetErrno = 0x00050000
	errnoEPERM      = 1
	errnoENOSYS     = 38

	// Offsets into struct seccomp_data.
	offNr         = 0
	offArch       = 4
	offArg0Low    = 16
	offArg1Low    = 24
	x32SyscallBit = 0x40000000

	tiocsti   = 0x5412
	tioclinux = 0x541c
)

type syscallTable struct {
	arch    uint32
	x32     bool
	ioctl   uint32
	blocked []uint32
}

// blocked: ptrace, process_vm_readv, process_vm_writev.
var (
	tableX86_64 = syscallTable{arch: 0xc000003e, x32: true, ioctl: 16, blocked: []uint32{101, 310, 311}}
	tableI386   = syscallTable{arch: 0x40000003, ioctl: 54, blocked: []uint32{26, 347, 348}}
	tableARM64  = syscallTable{arch: 0xc00000b7, ioctl: 29, blocked: []uint32{117, 270, 271}}
	tableARM    = syscallTable{arch: 0x40000028, ioctl: 54, blocked: []uint32{26, 376, 377}}
)

var archTables = map[string][]syscallTable{
	"amd64": {tableX86_64, tableI386},
	"arm64": {tableARM64, tableARM},
}

type insn struct {
	code   uint16
	jt, jf string
	k      uint32
	label  string
}

func Sandbox(goarch string) ([]byte, error) {
	tables, ok := archTables[goarch]
	if !ok {
		return nil, fmt.Errorf("seccomp: unsupported architecture %s", goarch)
	}

	var prog []insn
	emit := func(i insn) { prog = append(prog, i) }
	label := func(name string) { prog = append(prog, insn{label: name}) }

	// Dispatch on arch; unknown arches get ENOSYS.
	emit(insn{code: bpfLdAbsW, k: offArch})
	for i, t := range tables {
		emit(insn{code: bpfJeqK, k: t.arch, jt: fmt.Sprintf("arch%d", i)})
	}
	emit(insn{code: bpfRetK, k: seccompRetErrno | errnoENOSYS})

	for i, t := range tables {
		label(fmt.Sprintf("arch%d", i))
		emit(insn{code: bpfLdAbsW, k: offNr})
		// x32 syscalls would bypass the native numbers.
		if t.x32 {
			emit(insn{code: bpfJgeK, k: x32SyscallBit, jt: "deny"})
		}
		for _, nr := range t.blocked {
			emit(insn{code: bpfJeqK, k: nr, jt: "deny"})
		}
		emit(insn{code: bpfJeqK, k: t.ioctl, jt: "ioctl", jf: "allow"})
	}

	// The kernel ignores the high 32 bits of the ioctl cmd, so compare only the low word.
	label("ioctl")
	emit(insn{code: bpfLdAbsW, k: offArg1Low})
	emit(insn{code: bpfJeqK, k: tiocsti, jt: "deny"})
	emit(insn{code: bpfJeqK, k: tioclinux, jt: "deny"})
	label("allow")
	emit(insn{code: bpfRetK, k: seccompRetAllow})
	label("deny")
	emit(insn{code: bpfRetK, k: seccompRetErrno | errnoEPERM})

	return assemble(prog)
}

func assemble(prog []insn) ([]byte, error) {
	labels := map[string]int{}
	var real []insn
	for _, i := range prog {
		if i.label != "" {
			labels[i.label] = len(real)
			continue
		}
		real = append(real, i)
	}

	out := make([]byte, 0, 8*len(real))
	for pc, i := range real {
		jt, err := jump(labels, i.jt, pc)
		if err != nil {
			return nil, err
		}
		jf, err := jump(labels, i.jf, pc)
		if err != nil {
			return nil, err
		}
		out = binary.LittleEndian.AppendUint16(out, i.code)
		out = append(out, jt, jf)
		out = binary.LittleEndian.AppendUint32(out, i.k)
	}
	return out, nil
}

func jump(labels map[string]int, name string, pc int) (uint8, error) {
	if name == "" {
		return 0, nil
	}
	target, ok := labels[name]
	if !ok {
		return 0, fmt.Errorf("seccomp: undefined label %s", name)
	}
	off := target - pc - 1
	if off < 0 || off > 255 {
		return 0, fmt.Errorf("seccomp: jump to %s out of range", name)
	}
	return uint8(off), nil
}
