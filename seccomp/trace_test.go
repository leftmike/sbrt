package seccomp

import "testing"

func TestTrace(t *testing.T) {
	const (
		allow  = seccompRetAllow
		notify = seccompRetUserNotif
		eperm  = seccompRetErrno | errnoEPERM
		enosys = seccompRetErrno | errnoENOSYS
	)
	cases := map[string][]struct {
		name string
		d    seccompData
		want uint32
	}{
		"amd64": {
			{"read", seccompData{nr: 0, arch: tableX86_64.arch}, allow},
			{"openat", seccompData{nr: 257, arch: tableX86_64.arch}, notify},
			{"open", seccompData{nr: 2, arch: tableX86_64.arch}, notify},
			{"execve", seccompData{nr: 59, arch: tableX86_64.arch}, notify},
			{"fchmodat2", seccompData{nr: 452, arch: tableX86_64.arch}, notify},
			{"fstat on an fd", seccompData{nr: 5, arch: tableX86_64.arch}, allow},
			{"io_uring_setup", seccompData{nr: 425, arch: tableX86_64.arch}, eperm},
			{"i386 open", seccompData{nr: 5, arch: tableI386.arch}, enosys},
		},
		"arm64": {
			{"read", seccompData{nr: 63, arch: tableARM64.arch}, allow},
			{"openat", seccompData{nr: 56, arch: tableARM64.arch}, notify},
			{"execve", seccompData{nr: 221, arch: tableARM64.arch}, notify},
			{"io_uring_setup", seccompData{nr: 425, arch: tableARM64.arch}, eperm},
			{"arm32", seccompData{nr: 5, arch: tableARM.arch}, enosys},
		},
	}
	for goarch, tcs := range cases {
		prog, err := Trace(goarch)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range tcs {
			if got := runBPF(t, prog, c.d); got != c.want {
				t.Errorf("%s %s: got %#x, want %#x", goarch, c.name, got, c.want)
			}
		}

		syscalls, _ := TracedSyscalls(goarch)
		for nr, s := range syscalls {
			if got := runBPF(t, prog, seccompData{nr: nr, arch: traceTables[goarch].arch}); got != notify {
				t.Errorf("%s %s (%d) is in the table but not trapped", goarch, s.Name, nr)
			}
			if len(s.Paths) == 0 {
				t.Errorf("%s %s has no path arguments", goarch, s.Name)
			}
		}
	}
	if _, err := Trace("mips"); err == nil {
		t.Error("expected error for unsupported architecture")
	}
}
