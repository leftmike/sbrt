//go:build linux

package test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const directProbe = `
import errno, os, socket, sys
port = int(sys.argv[1])
lan = sys.argv[2]
def attempt(name, fn):
    try:
        fn()
        print(name, "CONNECTED")
    except OSError as e:
        print(name, errno.errorcode.get(e.errno, str(e.errno)) if e.errno else type(e).__name__)
def tcp(addr, family=socket.AF_INET):
    def go():
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect(addr)
    return go
def udp_dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01", ("8.8.8.8", 53))
    s.recvfrom(512)
def resolve():
    socket.getaddrinfo("example.com", 443)
def raw():
    socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
def packet():
    socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
def via_proxy_socket():
    s = socket.socket(socket.AF_UNIX)
    s.connect("/run/sbrt/proxy.sock")
    s.sendall(b"CONNECT unlisted.example:443 HTTP/1.1\r\nHost: unlisted.example:443\r\n\r\n")
    reply = s.recv(200).split(b"\r\n")[0].decode()
    if " 200 " in reply + " ":
        return
    raise OSError(0, reply)
attempt("host-loopback", tcp(("127.0.0.1", port)))
attempt("public-v4", tcp(("1.1.1.1", 443)))
attempt("public-v6", tcp(("2606:4700:4700::1111", 443), socket.AF_INET6))
attempt("lan", tcp((lan, port)))
attempt("udp-dns", udp_dns)
attempt("resolve", resolve)
attempt("raw-icmp", raw)
attempt("af-packet", packet)
print("interfaces", " ".join(sorted(n for _, n in socket.if_nameindex())))
try:
    via_proxy_socket()
    print("proxy-socket CONNECTED")
except OSError as e:
    print("proxy-socket", e.strerror if e.errno == 0 else errno.errorcode[e.errno])
`

func lanAddr() string {
	ifaces, _ := net.InterfaceAddrs()
	for _, a := range ifaces {
		if ip, _, err := net.ParseCIDR(a.String()); err == nil && ip.To4() != nil && !ip.IsLoopback() {
			return ip.String()
		}
	}
	return "192.0.2.1"
}

func TestSandboxDirectConnectionsFail(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "reached")
	}))
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = l
	srv.Start()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	se.write(t, filepath.Join(se.proj, "direct.py"), directProbe)

	out, err := se.sbrt("-a", "example.com:443", "--", "python3", "direct.py", port, lanAddr())
	if err != nil && !strings.Contains(out, "interfaces") {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Logf("sandbox output:\n%s", out)
	for _, line := range strings.Split(out, "\n") {
		if strings.HasSuffix(line, " CONNECTED") {
			t.Errorf("a direct connection worked: %s", line)
		}
	}
	for _, want := range []string{
		"host-loopback ECONNREFUSED", "public-v4 ENETUNREACH", "public-v6 ENETUNREACH", "lan ENETUNREACH",
		"udp-dns ENETUNREACH", "raw-icmp EPERM", "af-packet EPERM", "interfaces lo\n",
		"proxy-socket HTTP/1.1 403 Forbidden",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if !strings.Contains(out, "resolve ") || strings.Contains(out, "resolve CONNECTED") {
		t.Errorf("name resolution inside the sandbox should fail")
	}
}
