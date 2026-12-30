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
		prog, err := Trace(goarch, true, false)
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
	if _, err := Trace("mips", true, true); err == nil {
		t.Error("expected error for unsupported architecture")
	}
}

func TestTraceProcs(t *testing.T) {
	const (
		allow  = seccompRetAllow
		notify = seccompRetUserNotif
		eperm  = seccompRetErrno | errnoEPERM
	)
	x := tableX86_64.arch
	a := tableARM64.arch
	cases := []struct {
		goarch       string
		files, procs bool
		name         string
		d            seccompData
		want         uint32
	}{
		{"amd64", false, true, "execve", seccompData{nr: 59, arch: x}, notify},
		{"amd64", false, true, "fork", seccompData{nr: 57, arch: x}, notify},
		{"amd64", false, true, "clone process", seccompData{nr: 56, arch: x, args: [6]uint64{0x11}}, notify},
		{"amd64", false, true, "clone thread", seccompData{nr: 56, arch: x, args: [6]uint64{0x3d0f00}}, allow},
		{"amd64", false, true, "clone3", seccompData{nr: 435, arch: x}, notify},
		{"amd64", false, true, "kill", seccompData{nr: 62, arch: x}, notify},
		{"amd64", false, true, "openat not traced", seccompData{nr: 257, arch: x}, allow},
		{"amd64", false, true, "io_uring allowed without files", seccompData{nr: 425, arch: x}, allow},
		{"amd64", true, false, "clone not traced without procs", seccompData{nr: 56, arch: x, args: [6]uint64{0x11}}, allow},
		{"amd64", true, true, "openat with both", seccompData{nr: 257, arch: x}, notify},
		{"amd64", true, true, "io_uring with files", seccompData{nr: 425, arch: x}, eperm},
		{"arm64", false, true, "clone process", seccompData{nr: 220, arch: a, args: [6]uint64{0x11}}, notify},
		{"arm64", false, true, "clone thread", seccompData{nr: 220, arch: a, args: [6]uint64{0x10000}}, allow},
		{"arm64", false, true, "execve", seccompData{nr: 221, arch: a}, notify},
		{"arm64", false, true, "tgkill", seccompData{nr: 131, arch: a}, notify},
	}
	for _, c := range cases {
		prog, err := Trace(c.goarch, c.files, c.procs)
		if err != nil {
			t.Fatal(err)
		}
		if got := runBPF(t, prog, c.d); got != c.want {
			t.Errorf("%s files=%v procs=%v %s: got %#x, want %#x", c.goarch, c.files, c.procs, c.name, got, c.want)
		}
	}
	for goarch, tt := range traceTables {
		prog, _ := Trace(goarch, false, true)
		for nr, p := range tt.procs {
			if nr == tt.clone {
				continue
			}
			if got := runBPF(t, prog, seccompData{nr: nr, arch: tt.arch}); got != notify {
				t.Errorf("%s %s (%d) is in the table but not trapped", goarch, p.Name, nr)
			}
		}
	}
}

func TestOpenAccess(t *testing.T) {
	const (
		wronly = 0x1
		rdwr   = 0x2
		excl   = 0x80
		append = 0x400
		dirX86 = 0x10000
		dirARM = 0x4000
	)
	for flags, want := range map[uint64]string{
		0:                                 AccessRead,
		0x80000:                           AccessRead,
		dirX86:                            AccessRead,
		dirARM:                            AccessRead,
		wronly:                            AccessWrite,
		rdwr:                              AccessWrite,
		wronly | append:                   AccessWrite,
		oTrunc:                            AccessWrite,
		oCreat:                            AccessCreate,
		wronly | oCreat | oTrunc:          AccessCreate,
		rdwr | oCreat | excl:              AccessCreate,
		wronly | oCreat | append:          AccessCreate,
		oPath:                             AccessStat,
		oPath | rdwr | oCreat:             AccessStat,
		rdwr | oTmpfile | dirX86:          AccessWrite,
		wronly | oTmpfile | dirARM | excl: AccessWrite,
	} {
		if got := OpenAccess(flags); got != want {
			t.Errorf("%#x: got %s, want %s", flags, got, want)
		}
	}
}

func TestTracedAccess(t *testing.T) {
	valid := map[string]bool{AccessWrite: true, AccessCreate: true, AccessDelete: true, AccessRename: true,
		AccessLink: true, AccessExec: true, AccessStat: true, AccessOther: true}
	byName := map[string]string{}
	for goarch, table := range traceTables {
		for _, s := range table.syscalls {
			if _, _, opens := s.OpenFlags(); opens != (s.Access == accessByFlags) || !opens && !valid[s.Access] {
				t.Errorf("%s %s: access %q", goarch, s.Name, s.Access)
			}
			if pair := s.Access == AccessRename || s.Access == AccessLink; pair != (len(s.Paths) == 2) {
				t.Errorf("%s %s: access %q with %d paths", goarch, s.Name, s.Access, len(s.Paths))
			}
			if a, ok := byName[s.Name]; ok && a != s.Access {
				t.Errorf("%s: access %q and %q", s.Name, a, s.Access)
			}
			byName[s.Name] = s.Access
		}
	}
}
