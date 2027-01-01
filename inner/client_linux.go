package inner

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// clientPid finds the process at the other end of a loopback connection, or
// returns 0 if it can't tell.
func clientPid(c net.Conn) uint32 {
	client, ok1 := c.RemoteAddr().(*net.TCPAddr)
	server, ok2 := c.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return 0
	}
	inode := socketInode(client, server)
	if inode == "" {
		return 0
	}
	return socketOwner(socketHolders(inode), parentPid)
}

// socketInode finds the socket with the given addresses. A client may use an
// IPv6 socket with IPv4-mapped addresses, which is only listed in tcp6.
func socketInode(local, remote *net.TCPAddr) string {
	for _, f := range []struct{ name, prefix string }{{"tcp", ""}, {"tcp6", "0000000000000000FFFF0000"}} {
		b, err := os.ReadFile("/proc/self/net/" + f.name)
		if err != nil {
			continue
		}
		if inode := findSocket(string(b), f.prefix+hexAddr(local), f.prefix+hexAddr(remote)); inode != "" {
			return inode
		}
	}
	return ""
}

func hexAddr(a *net.TCPAddr) string {
	ip := a.IP.To4()
	if ip == nil {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString([]byte{ip[3], ip[2], ip[1], ip[0]})) + fmt.Sprintf(":%04X", a.Port)
}

func findSocket(table, local, remote string) string {
	for line := range strings.SplitSeq(table, "\n") {
		f := strings.Fields(line)
		if len(f) > 9 && f[1] == local && f[2] == remote && f[9] != "0" {
			return f[9]
		}
	}
	return ""
}

func socketHolders(inode string) []uint32 {
	want := "socket:[" + inode + "]"
	var pids []uint32
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		pid, err := strconv.ParseUint(p.Name(), 10, 32)
		if err != nil {
			continue
		}
		dir := "/proc/" + p.Name() + "/fd/"
		fds, _ := os.ReadDir(dir)
		for _, fd := range fds {
			if link, err := os.Readlink(dir + fd.Name()); err == nil && link == want {
				pids = append(pids, uint32(pid))
				break
			}
		}
	}
	return pids
}

// socketOwner picks the holder the others inherited the socket from: the one
// with no ancestor among them. Children hold it too, if only between fork and
// exec. It returns 0 if that leaves more than one.
func socketOwner(holders []uint32, parent func(uint32) uint32) uint32 {
	held := map[uint32]bool{}
	for _, pid := range holders {
		held[pid] = true
	}
	var owner uint32
next:
	for _, pid := range holders {
		seen := map[uint32]bool{pid: true}
		for p := parent(pid); p != 0 && !seen[p]; p = parent(p) {
			if held[p] {
				continue next
			}
			seen[p] = true
		}
		if owner != 0 {
			return 0
		}
		owner = pid
	}
	return owner
}
