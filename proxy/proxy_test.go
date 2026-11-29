package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leftmike/sbrt/policy"
)

func patterns(t *testing.T, ss ...string) []policy.HostPattern {
	t.Helper()
	var ps []policy.HostPattern
	for _, s := range ss {
		p, err := policy.ParseHostPattern(s)
		if err != nil {
			t.Fatal(err)
		}
		p.Origin = "test"
		ps = append(ps, p)
	}
	return ps
}

type fakeDNS struct {
	mu      sync.Mutex
	records map[string][]string
	lookups []string
}

func (f *fakeDNS) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups = append(f.lookups, host)
	rs, ok := f.records[host]
	if !ok {
		return nil, fmt.Errorf("no such host %s", host)
	}
	var addrs []netip.Addr
	for _, r := range rs {
		addrs = append(addrs, netip.MustParseAddr(r))
	}
	return addrs, nil
}

func (f *fakeDNS) looked(host string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range f.lookups {
		if h == host {
			return true
		}
	}
	return false
}

func TestDecide(t *testing.T) {
	dns := &fakeDNS{records: map[string][]string{
		"api.example.com":   {"93.184.216.34"},
		"gist.example.com":  {"93.184.216.35"},
		"intranet.corp":     {"10.1.2.3"},
		"mixed.example.com": {"10.0.0.1", "93.184.216.36"},
		"meta.example.com":  {"169.254.169.254"},
	}}
	p := &Proxy{
		Allow:    patterns(t, "*.example.com:443", "intranet.corp", "10.1.0.0/16", "8.8.8.8:53"),
		Deny:     patterns(t, "gist.example.com", "93.184.216.32/30"),
		Resolver: dns.resolve,
	}
	cases := []struct {
		host   string
		port   int
		ok     bool
		reason string
	}{
		{"api.example.com", 443, false, "denied by 93.184.216.32/30"},
		{"mixed.example.com", 443, true, "allowed by *.example.com:443"},
		{"api.example.com", 80, false, "not in allow list"},
		{"gist.example.com", 443, false, "denied by gist.example.com"},
		{"unlisted.org", 443, false, "not in allow list"},
		{"intranet.corp", 22, true, "allowed by intranet.corp"},
		{"meta.example.com", 443, false, "private address 169.254.169.254"},
		{"8.8.8.8", 53, true, "allowed"},
		{"8.8.8.8", 443, false, "not in allow list"},
		{"10.1.9.9", 80, true, "allowed"},
		{"127.0.0.1", 80, false, "not in allow list"},
		{"nxdomain.example.com", 443, false, "lookup failed"},
	}
	for _, c := range cases {
		d := p.Decide(context.Background(), c.host, c.port)
		if d.Allowed != c.ok || !strings.Contains(d.Reason, c.reason) {
			t.Errorf("%s:%d = %v %q, want %v %q", c.host, c.port, d.Allowed, d.Reason, c.ok, c.reason)
		}
	}

	d := p.Decide(context.Background(), "mixed.example.com", 443)
	if len(d.Addrs) != 1 || d.Addrs[0].String() != "93.184.216.36" {
		t.Errorf("private address should be dropped from the dial list: %v", d.Addrs)
	}

	for _, h := range []string{"unlisted.org", "gist.example.com"} {
		if dns.looked(h) {
			t.Errorf("%s must be refused without a DNS lookup", h)
		}
	}
}

func TestDecideStarStillGuardsPrivate(t *testing.T) {
	p := &Proxy{
		Allow:    patterns(t, "*"),
		Resolver: (&fakeDNS{records: map[string][]string{"x.test": {"192.168.1.1"}}}).resolve,
	}
	if d := p.Decide(context.Background(), "x.test", 80); d.Allowed {
		t.Error("a hostname wildcard must not reach private addresses")
	}
	if d := p.Decide(context.Background(), "127.0.0.1", 80); d.Allowed {
		t.Error("* must not reach loopback")
	}
}

func TestRestricted(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.0.1", "169.254.169.254", "fe80::1",
		"fd00::1", "0.0.0.0", "::", "100.100.100.200", "::ffff:10.0.0.1", "224.0.0.1", "64:ff9b::a00:1",
	} {
		if !Restricted(netip.MustParseAddr(s)) {
			t.Errorf("%s should be restricted", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "8.8.8.8", "2606:4700::1111"} {
		if Restricted(netip.MustParseAddr(s)) {
			t.Errorf("%s should not be restricted", s)
		}
	}
}

func startProxy(t *testing.T, p *Proxy) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(l)
	t.Cleanup(func() { p.Close() })
	return l.Addr().String()
}

func TestHTTPForwarding(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s path=%s xff=%q", r.Host, r.URL.Path, r.Header.Get("X-Forwarded-For"))
	}))
	defer backend.Close()
	_, port, _ := net.SplitHostPort(backend.Listener.Addr().String())

	p := &Proxy{
		Allow: patterns(t, "app.test", "127.0.0.1"),
		Resolver: (&fakeDNS{records: map[string][]string{
			"app.test": {"127.0.0.1"}, "other.test": {"127.0.0.1"},
		}}).resolve,
	}
	proxyAddr := startProxy(t, p)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr})}}

	resp, err := client.Get("http://app.test:" + port + "/hello")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != `host=app.test:`+port+` path=/hello xff=""` {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}

	resp, err = client.Get("http://other.test:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "not in allow list") {
		t.Errorf("status %d, body %q", resp.StatusCode, body)
	}

	if got := p.Blocked(); len(got) != 1 || got[0] != "other.test:"+port {
		t.Errorf("blocked: %v", got)
	}
}

func TestConnectTunnel(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(echo.Addr().String())

	p := &Proxy{
		Allow:    patterns(t, "echo.test:"+port, "127.0.0.1"),
		Resolver: (&fakeDNS{records: map[string][]string{"echo.test": {"127.0.0.1"}}}).resolve,
	}
	proxyAddr := startProxy(t, p)

	connect := func(target string) (net.Conn, *bufio.Reader, int) {
		c, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		r := bufio.NewReader(c)
		resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		return c, r, resp.StatusCode
	}

	c, r, status := connect("echo.test:" + port)
	if status != 200 {
		t.Fatalf("CONNECT status %d", status)
	}
	fmt.Fprint(c, "ping\n")
	line, err := r.ReadString('\n')
	if err != nil || line != "ping\n" {
		t.Errorf("echo: %q %v", line, err)
	}
	c.Close()

	c, _, status = connect("echo.test:1")
	c.Close()
	if status != http.StatusForbidden {
		t.Errorf("wrong port: status %d", status)
	}
	c, _, status = connect("nowhere.test:443")
	c.Close()
	if status != http.StatusForbidden {
		t.Errorf("unlisted host: status %d", status)
	}
}

func TestSummary(t *testing.T) {
	if s := Summary(nil, 5); s != "" {
		t.Errorf("empty: %q", s)
	}
	if s := Summary([]string{"a:443"}, 5); s != "sbrt: blocked 1 host: a:443" {
		t.Errorf("one: %q", s)
	}
	if s := Summary([]string{"a:1", "b:2", "c:3"}, 2); s != "sbrt: blocked 3 hosts: a:1, b:2, …" {
		t.Errorf("limit: %q", s)
	}
}

func TestCloseBeforeServe(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{}
	p.Close()
	done := make(chan error, 1)
	go func() { done <- p.Serve(l) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve kept running after Close")
	}
	if _, err := net.Dial("tcp", l.Addr().String()); err == nil {
		t.Error("the listener should be closed")
	}
}

func TestPlainHTTPForwardsUnchanged(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s ae=%q", r.Host, r.Header.Get("Accept-Encoding"))
	}))
	defer backend.Close()
	_, port, _ := net.SplitHostPort(backend.Listener.Addr().String())
	p := &Proxy{
		Allow:    patterns(t, "app.test", "127.0.0.1"),
		Resolver: (&fakeDNS{records: map[string][]string{"app.test": {"127.0.0.1"}}}).resolve,
	}
	addr := startProxy(t, p)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET http://app.test:%s/ HTTP/1.1\r\nHost: evil.com\r\nConnection: close\r\n\r\n", port)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if want := fmt.Sprintf("host=app.test:%s ae=\"\"", port); string(b) != want {
		t.Errorf("backend saw %q, want %q: the URL decides the host, and nothing may be added", b, want)
	}
}

func TestCloseEndsTunnels(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(echo.Addr().String())
	p := &Proxy{Allow: patterns(t, "127.0.0.1")}
	addr := startProxy(t, p)

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n", port, port)
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	fmt.Fprint(c, "ping\n")
	if line, _ := r.ReadString('\n'); line != "ping\n" {
		t.Fatalf("echo: %q", line)
	}

	p.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.ReadString('\n'); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("tunnel still open after Close: %v", err)
	}
	if n := len(p.tunnels); n != 0 {
		t.Errorf("%d tunnels still tracked", n)
	}
}
