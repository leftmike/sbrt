package inner

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/leftmike/sbrt/seccomp"
)

const traceSockFD = 3

type Record struct {
	Pid     uint32 `json:"pid"`
	Syscall string `json:"syscall"`
	Path    string `json:"path"`
}

// TraceMain installs the trace filter on this thread, hands the listener to
// __inner, then execs the command: the filter applies to it and its children.
func TraceMain(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "sbrt: __trace: usage: __trace PATH ARGV...")
		return 125
	}
	path, argv := args[0], args[1:]

	prog, err := seccomp.Trace(runtime.GOARCH)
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
		fmt.Fprintf(os.Stderr, "sbrt: --log-files needs seccomp user notification (Linux 5.5 or newer): %v\n", errno)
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

func serveNotifications(listener int, out io.Writer) {
	syscalls, err := seccomp.TracedSyscalls(runtime.GOARCH)
	if err != nil {
		return
	}
	enc := json.NewEncoder(out)
	for {
		var n seccompNotif
		switch errno := ioctl(listener, unix.SECCOMP_IOCTL_NOTIF_RECV, unsafe.Pointer(&n)); errno {
		case 0:
		case unix.EINTR, unix.ENOENT:
			continue
		default:
			return
		}

		var records []Record
		if t, ok := syscalls[uint32(n.Data.Nr)]; ok {
			for _, pa := range t.Paths {
				if path, ok := resolvePath(n.Pid, n.Data.Args, pa); ok {
					records = append(records, Record{Pid: n.Pid, Syscall: t.Name, Path: path})
				}
			}
		}
		id := n.ID
		valid := ioctl(listener, unix.SECCOMP_IOCTL_NOTIF_ID_VALID, unsafe.Pointer(&id)) == 0

		resp := seccompNotifResp{ID: n.ID, Flags: unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE}
		ioctl(listener, unix.SECCOMP_IOCTL_NOTIF_SEND, unsafe.Pointer(&resp))

		if valid {
			for _, r := range records {
				enc.Encode(r)
			}
		}
	}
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
	f, err := os.Open("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/mem")
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readCString(f, addr)
}

func readCString(f *os.File, addr uint64) (string, error) {
	const pathMax = 4096
	const page = 4096
	var buf []byte
	for len(buf) < pathMax {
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
				return string(append(buf, chunk[:i]...)), nil
			}
		}
		buf = append(buf, chunk...)
	}
	return "", errors.New("path too long")
}
