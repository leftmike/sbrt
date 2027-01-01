package inner

import (
	"net"
	"os"
	"testing"
)

func TestSocketOwner(t *testing.T) {
	parents := map[uint32]uint32{2: 1, 3: 2, 4: 3, 5: 2, 6: 1, 7: 6, 20: 30, 30: 1}
	parent := func(pid uint32) uint32 { return parents[pid] }
	for _, c := range []struct {
		name    string
		holders []uint32
		want    uint32
	}{
		{"none", nil, 0},
		{"one", []uint32{4}, 4},
		{"parent and child", []uint32{2, 3}, 2},
		{"grandchild, with the child between not holding it", []uint32{2, 4}, 2},
		{"parent with several children", []uint32{2, 3, 5}, 2},
		{"parent with a higher pid", []uint32{20, 30}, 30},
		{"siblings whose parent let go", []uint32{3, 5}, 0},
		{"unrelated", []uint32{2, 7}, 0},
	} {
		if got := socketOwner(c.holders, parent); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestFindSocket(t *testing.T) {
	const table = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0C38 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0 100 0 0 10 0
   1: 0100007F:0C38 0100007F:CAFE 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0 20 4 30 10 -1
   2: 0100007F:CAFE 0100007F:0C38 01 00000000:00000000 00:00000000 00000000  1000        0 333 1 0 20 4 30 10 -1
   3: 0100007F:CAFF 0100007F:0C38 05 00000000:00000000 00:00000000 00000000     0        0 0 1 0 20 4 30 10 -1
`
	server := hexAddr(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ProxyPort})
	for port, want := range map[int]string{0xCAFE: "333", 0xCAFF: "", 0xCAFD: ""} {
		if got := findSocket(table, hexAddr(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}), server); got != want {
			t.Errorf("port %#x: got %q, want %q", port, got, want)
		}
	}
}

func TestClientPid(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if got := clientPid(server); got != uint32(os.Getpid()) {
		t.Errorf("got %d, want %d", got, os.Getpid())
	}
	client.Close()
	if got := clientPid(server); got != 0 {
		t.Errorf("after the client closed: got %d", got)
	}
}
