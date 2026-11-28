package seccomp

import (
	"encoding/binary"
	"testing"
)

type seccompData struct {
	nr   uint32
	arch uint32
	args [6]uint64
}

func (d seccompData) word(off uint32) uint32 {
	var buf [64]byte
	binary.LittleEndian.PutUint32(buf[0:], d.nr)
	binary.LittleEndian.PutUint32(buf[4:], d.arch)
	for i, a := range d.args {
		binary.LittleEndian.PutUint64(buf[16+8*i:], a)
	}
	return binary.LittleEndian.Uint32(buf[off:])
}

func runBPF(t *testing.T, prog []byte, d seccompData) uint32 {
	t.Helper()
	var acc uint32
	for pc := 0; pc < len(prog)/8; pc++ {
		ins := prog[8*pc:]
		code := binary.LittleEndian.Uint16(ins)
		jt, jf := int(ins[2]), int(ins[3])
		k := binary.LittleEndian.Uint32(ins[4:])
		switch code {
		case bpfLdAbsW:
			acc = d.word(k)
		case bpfJeqK:
			if acc == k {
				pc += jt
			} else {
				pc += jf
			}
		case bpfJgeK:
			if acc >= k {
				pc += jt
			} else {
				pc += jf
			}
		case bpfJsetK:
			if acc&k != 0 {
				pc += jt
			} else {
				pc += jf
			}
		case bpfRetK:
			return k
		default:
			t.Fatalf("unknown opcode %#x at %d", code, pc)
		}
	}
	t.Fatal("program fell off the end")
	return 0
}

func TestSandbox(t *testing.T) {
	const (
		allow  = seccompRetAllow
		eperm  = seccompRetErrno | errnoEPERM
		enosys = seccompRetErrno | errnoENOSYS
	)
	type tc struct {
		name string
		d    seccompData
		want uint32
	}
	cases := map[string][]tc{
		"amd64": {
			{"read", seccompData{nr: 0, arch: tableX86_64.arch}, allow},
			{"ptrace", seccompData{nr: 101, arch: tableX86_64.arch}, eperm},
			{"process_vm_readv", seccompData{nr: 310, arch: tableX86_64.arch}, eperm},
			{"process_vm_writev", seccompData{nr: 311, arch: tableX86_64.arch}, eperm},
			{"ioctl TIOCSTI", seccompData{nr: 16, arch: tableX86_64.arch, args: [6]uint64{0, tiocsti}}, eperm},
			{"ioctl TIOCSTI high bits", seccompData{nr: 16, arch: tableX86_64.arch, args: [6]uint64{0, 1<<32 | tiocsti}}, eperm},
			{"ioctl TIOCLINUX", seccompData{nr: 16, arch: tableX86_64.arch, args: [6]uint64{0, tioclinux}}, eperm},
			{"ioctl TIOCSPGRP", seccompData{nr: 16, arch: tableX86_64.arch, args: [6]uint64{0, 0x5410}}, allow},
			{"ioctl TIOCGWINSZ", seccompData{nr: 16, arch: tableX86_64.arch, args: [6]uint64{1, 0x5413}}, allow},
			{"TIOCSTI as another syscall's arg", seccompData{nr: 0, arch: tableX86_64.arch, args: [6]uint64{0, tiocsti}}, allow},
			{"x32 ioctl", seccompData{nr: x32SyscallBit | 16, arch: tableX86_64.arch, args: [6]uint64{0, tiocsti}}, eperm},
			{"x32 read", seccompData{nr: x32SyscallBit, arch: tableX86_64.arch}, eperm},
			{"i386 ptrace", seccompData{nr: 26, arch: tableI386.arch}, eperm},
			{"i386 ioctl TIOCSTI", seccompData{nr: 54, arch: tableI386.arch, args: [6]uint64{0, tiocsti}}, eperm},
			{"i386 process_vm_readv", seccompData{nr: 347, arch: tableI386.arch}, eperm},
			{"i386 nr 101 is not ptrace", seccompData{nr: 101, arch: tableI386.arch}, allow},
			{"i386 nr 16 is not ioctl", seccompData{nr: 16, arch: tableI386.arch, args: [6]uint64{0, tiocsti}}, allow},
			{"unknown arch", seccompData{nr: 0, arch: tableARM64.arch}, enosys},
		},
		"arm64": {
			{"read", seccompData{nr: 63, arch: tableARM64.arch}, allow},
			{"ptrace", seccompData{nr: 117, arch: tableARM64.arch}, eperm},
			{"process_vm_readv", seccompData{nr: 270, arch: tableARM64.arch}, eperm},
			{"ioctl TIOCSTI", seccompData{nr: 29, arch: tableARM64.arch, args: [6]uint64{0, tiocsti}}, eperm},
			{"ioctl TIOCSTI high bits", seccompData{nr: 29, arch: tableARM64.arch, args: [6]uint64{0, 7<<32 | tiocsti}}, eperm},
			{"no x32 on arm64", seccompData{nr: x32SyscallBit, arch: tableARM64.arch}, allow},
			{"arm ptrace", seccompData{nr: 26, arch: tableARM.arch}, eperm},
			{"arm ioctl TIOCLINUX", seccompData{nr: 54, arch: tableARM.arch, args: [6]uint64{0, tioclinux}}, eperm},
			{"unknown arch", seccompData{nr: 0, arch: tableX86_64.arch}, enosys},
		},
	}
	for goarch, tcs := range cases {
		prog, err := Sandbox(goarch)
		if err != nil {
			t.Fatal(err)
		}
		if len(prog)%8 != 0 {
			t.Fatalf("%s: program length %d is not a multiple of 8", goarch, len(prog))
		}
		for _, c := range tcs {
			if got := runBPF(t, prog, c.d); got != c.want {
				t.Errorf("%s %s: got %#x, want %#x", goarch, c.name, got, c.want)
			}
		}
	}
	if _, err := Sandbox("mips"); err == nil {
		t.Error("expected error for unsupported architecture")
	}
}
