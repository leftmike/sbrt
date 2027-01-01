package proxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/leftmike/sbrt/jsonlog"
)

func TestPreamble(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs SO_PEERCRED")
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer up.Close()
	get := fmt.Sprintf("GET %s/ HTTP/1.1\r\nHost: x\r\n\r\n", up.URL)
	connect := "CONNECT denied.test:443 HTTP/1.1\r\nHost: x\r\n\r\n"

	for _, c := range []struct {
		name   string
		relay  int
		sent   string
		status int
		event  string
		pid    any
	}{
		{"relay", os.Getpid(), "\x00\x01\x02\x03" + get, 200, "sbrt.net.request", int64(0x10203)},
		{"relay, denied", os.Getpid(), "\x00\x00\x00\x07" + connect, 403, "sbrt.net.deny", int64(7)},
		{"relay, unknown client", os.Getpid(), "\x00\x00\x00\x00" + get, 200, "sbrt.net.request", nil},
		{"direct", os.Getpid() + 1, get, 200, "sbrt.net.request", nil},
		{"direct with a forged preamble", os.Getpid() + 1, "\x00\x00\x00\x07" + get, 400, "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			l, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
			if err != nil {
				t.Skipf("can't create Unix sockets here: %v", err)
			}
			log := &syncBuffer{}
			p := &Proxy{Allow: patterns(t, "127.0.0.1"), NetLog: &NetLog{Out: jsonlog.NewWriter(log)},
				RelayPid: func() int { return c.relay }}
			go p.Serve(l)
			defer p.Close()

			conn, err := net.Dial("unix", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			io.WriteString(conn, c.sent)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil || resp.StatusCode != c.status {
				t.Fatalf("%v %v, want %d", resp, err, c.status)
			}
			io.Copy(io.Discard, resp.Body)
			conn.Close()
			p.server.Shutdown(t.Context())

			log.mu.Lock()
			defer log.mu.Unlock()
			events, err := jsonlog.Read(bytes.NewReader(log.b.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if c.event == "" {
				if len(events) != 0 {
					t.Errorf("events: %+v", events)
				}
				return
			}
			if len(events) != 1 || events[0].Name != c.event || events[0].Attrs["process.pid"] != c.pid {
				t.Errorf("events: %+v, want one %s with pid %v", events, c.event, c.pid)
			}
		})
	}
}
