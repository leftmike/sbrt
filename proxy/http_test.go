package proxy

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func rawRequest(t *testing.T, proxyAddr, req string) (*http.Response, string) {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, req)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func TestRejectedRequestForms(t *testing.T) {
	p := &Proxy{Allow: patterns(t, "*")}
	addr := startProxy(t, p)
	for _, req := range []string{
		"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
	} {
		resp, body := rawRequest(t, addr, req)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "absolute http:// URLs and CONNECT") {
			t.Errorf("%q: %d %q", strings.SplitN(req, "\r\n", 2)[0], resp.StatusCode, body)
		}
	}
}

func backendAddr(t *testing.T, h http.Handler) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return srv, port
}

func TestPlainHTTPPassThrough(t *testing.T) {
	var mu sync.Mutex
	var seen http.Header
	var seenBody string
	_, port := backendAddr(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen, seenBody = r.Header.Clone(), string(b)
		mu.Unlock()
		switch r.URL.Path {
		case "/missing":
			w.Header().Set("X-Upstream", "yes")
			http.Error(w, "nope", http.StatusNotFound)
		case "/redirect":
			http.Redirect(w, r, "http://elsewhere.test/", http.StatusFound)
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	p := &Proxy{
		Allow:    patterns(t, "app.test", "127.0.0.1"),
		Resolver: (&fakeDNS{records: map[string][]string{"app.test": {"127.0.0.1"}}}).resolve,
	}
	addr := startProxy(t, p)

	resp, body := rawRequest(t, addr, "POST http://app.test:"+port+"/post HTTP/1.1\r\nHost: app.test:"+port+
		"\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\nContent-Length: 5\r\n\r\nhello")
	mu.Lock()
	if resp.StatusCode != 200 || body != "ok" || seenBody != "hello" {
		t.Errorf("POST: %d %q, upstream body %q", resp.StatusCode, body, seenBody)
	}
	if seen.Get("Proxy-Authorization") != "" || seen.Get("Proxy-Connection") != "" {
		t.Errorf("proxy headers reached the upstream: %v", seen)
	}
	mu.Unlock()

	resp, body = rawRequest(t, addr, "GET http://app.test:"+port+"/missing HTTP/1.1\r\nHost: app.test\r\n\r\n")
	if resp.StatusCode != http.StatusNotFound || resp.Header.Get("X-Upstream") != "yes" || !strings.Contains(body, "nope") {
		t.Errorf("upstream 404 should pass through: %d %v %q", resp.StatusCode, resp.Header, body)
	}

	resp, _ = rawRequest(t, addr, "GET http://app.test:"+port+"/redirect HTTP/1.1\r\nHost: app.test\r\n\r\n")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://elsewhere.test/" {
		t.Errorf("redirects are returned, not followed: %d %v", resp.StatusCode, resp.Header)
	}
}

func TestPlainHTTPDefaultPortIs80(t *testing.T) {
	dns := &fakeDNS{records: map[string][]string{"app.test": {"93.184.216.34"}}}
	d := &recordingDialer{fail: map[string]bool{"93.184.216.34:80": true}}
	p := &Proxy{Allow: patterns(t, "app.test:443"), Resolver: dns.resolve, Dial: d.dial}
	addr := startProxy(t, p)
	resp, body := rawRequest(t, addr, "GET http://app.test/ HTTP/1.1\r\nHost: app.test\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "app.test:80 (not in allow list)") {
		t.Errorf("no port means 80, and only :443 is allowed: %d %q", resp.StatusCode, body)
	}

	p2 := &Proxy{Allow: patterns(t, "app.test:80"), Resolver: dns.resolve, Dial: d.dial}
	addr2 := startProxy(t, p2)
	resp, body = rawRequest(t, addr2, "GET http://app.test/ HTTP/1.1\r\nHost: app.test\r\n\r\n")
	if resp.StatusCode != http.StatusBadGateway || len(d.dialed) != 1 || d.dialed[0] != "93.184.216.34:80" {
		t.Errorf("allowed on :80, the upstream refuses: %d %q, dialed %v", resp.StatusCode, body, d.dialed)
	}
}

func TestConnectErrors(t *testing.T) {
	d := &recordingDialer{fail: map[string]bool{"93.184.216.34:443": true}}
	p := &Proxy{
		Allow:    patterns(t, "*"),
		Resolver: (&fakeDNS{records: map[string][]string{"down.test": {"93.184.216.34"}}}).resolve,
		Dial:     d.dial,
	}
	addr := startProxy(t, p)
	resp, body := rawRequest(t, addr, "CONNECT down.test:443 HTTP/1.1\r\nHost: down.test:443\r\n\r\n")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "connection refused") {
		t.Errorf("unreachable upstream: %d %q", resp.StatusCode, body)
	}
	resp, body = rawRequest(t, addr, "CONNECT down.test HTTP/1.1\r\nHost: down.test\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "invalid host:port") {
		t.Errorf("CONNECT without a port: %d %q", resp.StatusCode, body)
	}
}

func echoServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func openTunnel(t *testing.T, network, proxyAddr, target string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial(network, proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT %s: %v %v", target, resp, err)
	}
	return c, r
}

func TestTunnelLargeRoundTrip(t *testing.T) {
	port := echoServer(t)
	p := &Proxy{Allow: patterns(t, "127.0.0.1")}
	addr := startProxy(t, p)
	c, r := openTunnel(t, "tcp", addr, "127.0.0.1:"+port)
	defer c.Close()

	payload := make([]byte, 1<<20)
	rand.Read(payload)
	go func() {
		c.Write(payload)
		c.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("1 MB round trip: got %d bytes, equal=%v", len(got), bytes.Equal(got, payload))
	}
}

func TestServeOnUnixSocket(t *testing.T) {
	port := echoServer(t)
	sock := filepath.Join(t.TempDir(), "proxy.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("can't create a Unix socket here: %v", err)
	}
	p := &Proxy{Allow: patterns(t, "127.0.0.1")}
	go p.Serve(l)
	t.Cleanup(func() { p.Close() })

	c, r := openTunnel(t, "unix", sock, "127.0.0.1:"+port)
	defer c.Close()
	io.WriteString(c, "over unix\n")
	if line, err := r.ReadString('\n'); err != nil || line != "over unix\n" {
		t.Errorf("echo over a Unix-socket proxy: %q %v", line, err)
	}
}

func TestConcurrentRefusalsAndLog(t *testing.T) {
	var logMu sync.Mutex
	var log bytes.Buffer
	p := &Proxy{Allow: patterns(t, "allowed.test"), Log: writerFunc(func(b []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return log.Write(b)
	})}
	addr := startProxy(t, p)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			host := fmt.Sprintf("h%d.test:443", i%4)
			rawRequest(t, addr, "CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		}(i)
	}
	wg.Wait()

	blocked := p.Blocked()
	if strings.Join(blocked, " ") != "h0.test:443 h1.test:443 h2.test:443 h3.test:443" {
		t.Errorf("blocked: %v", blocked)
	}
	logMu.Lock()
	defer logMu.Unlock()
	if n := strings.Count(log.String(), "sbrt: deny h"); n != 20 {
		t.Errorf("%d deny log lines, want 20:\n%s", n, log.String())
	}
	if !strings.Contains(log.String(), "sbrt: deny h0.test:443 (not in allow list)") {
		t.Errorf("log:\n%s", log.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

func drainThenReplyServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				n, _ := io.Copy(io.Discard, c)
				fmt.Fprintf(c, "got %d bytes\n", n)
				c.Close()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func TestTunnelHalfCloseKeepsReplyPath(t *testing.T) {
	port := drainThenReplyServer(t)
	p := &Proxy{Allow: patterns(t, "127.0.0.1")}
	addr := startProxy(t, p)
	c, r := openTunnel(t, "tcp", addr, "127.0.0.1:"+port)
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))

	c.Write(make([]byte, 300000))
	c.(*net.TCPConn).CloseWrite()
	reply, err := io.ReadAll(r)
	if err != nil || string(reply) != "got 300000 bytes\n" {
		t.Errorf("the server replies only after the client finishes sending: %q %v", reply, err)
	}
}
