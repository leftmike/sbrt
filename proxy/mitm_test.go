package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leftmike/sbrt/jsonlog"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) records(t *testing.T) []netRecord {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	events, err := jsonlog.Read(bytes.NewReader(s.b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	recs := make([]netRecord, len(events))
	for i, e := range events {
		recs[i] = fromEvent(e)
	}
	return recs
}

func joinHostPort(a map[string]any, host, port string) string {
	h, _ := a[host].(string)
	if p, ok := a[port].(int64); ok {
		return net.JoinHostPort(h, strconv.FormatInt(p, 10))
	}
	return h
}

func fromBody(v any) *body {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	b := &body{}
	b.Size, _ = m["size"].(int64)
	b.Text, _ = m["text"].(string)
	b.Base64, _ = m["base64"].(string)
	b.Encoding, _ = m["encoding"].(string)
	b.Truncated, _ = m["truncated"].(bool)
	return b
}

func fromEvent(e jsonlog.Event) netRecord {
	a := e.Attrs
	str := func(k string) string { v, _ := a[k].(string); return v }
	num := func(k string) int64 { v, _ := a[k].(int64); return v }
	r := netRecord{Time: e.Time, Event: strings.TrimPrefix(e.Name, "sbrt.net."), Client: connInfo{id: uint64(num("sbrt.conn"))},
		Target: joinHostPort(a, "server.address", "server.port"), ALPN: str("tls.next_protocol"),
		Method: str("http.request.method"), URL: str("url.full"), Status: int(num("http.response.status_code")),
		ReqBody: fromBody(a["sbrt.http.request.body"]), RespBody: fromBody(a["sbrt.http.response.body"]),
		Sent: num("sbrt.bytes_sent"), Received: num("sbrt.bytes_received"), Error: str("error.message"),
		Millis: num("sbrt.duration_ms")}
	if _, ok := a["network.peer.address"]; ok {
		r.Addr = joinHostPort(a, "network.peer.address", "network.peer.port")
	}
	if v := str("tls.protocol.version"); v != "" && str("tls.protocol.name") == "tls" {
		r.TLS = "TLS " + v
	} else {
		r.TLS = v
	}
	if v := str("network.protocol.version"); v != "" {
		r.Proto = "HTTP/" + v
	}
	for k, v := range a {
		vs, _ := v.([]any)
		var hdr *http.Header
		var name string
		if n, ok := strings.CutPrefix(k, "http.request.header."); ok {
			hdr, name = &r.ReqHeaders, n
		} else if n, ok := strings.CutPrefix(k, "http.response.header."); ok {
			hdr, name = &r.RespHeaders, n
		} else {
			continue
		}
		if *hdr == nil {
			*hdr = http.Header{}
		}
		for _, x := range vs {
			hdr.Add(name, x.(string))
		}
	}
	return r
}

type mitmEnv struct {
	upstream *httptest.Server
	port     string
	proxy    *Proxy
	addr     string
	log      *syncBuffer
	trustCA  *x509.CertPool
}

func newMITM(t *testing.T, h http.Handler) *mitmEnv {
	t.Helper()
	up := httptest.NewUnstartedServer(h)
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())

	roots := x509.NewCertPool()
	roots.AddCert(up.Certificate())
	allow := patterns(t, "example.com:"+port, "127.0.0.1")
	ca, err := NewCA(allow)
	if err != nil {
		t.Fatal(err)
	}
	log := &syncBuffer{}
	p := &Proxy{
		Allow:    allow,
		Resolver: (&fakeDNS{records: map[string][]string{"example.com": {"127.0.0.1"}}}).resolve,
		CA:       ca,
		Roots:    roots,
		NetLog:   &NetLog{Out: jsonlog.NewWriter(log), BodyLimit: DefaultBodyLimit},
	}
	trust := x509.NewCertPool()
	trust.AddCert(ca.Cert)
	return &mitmEnv{upstream: up, port: port, proxy: p, addr: startProxy(t, p), log: log, trustCA: trust}
}

func events(recs []netRecord, event string) []netRecord {
	var out []netRecord
	for _, r := range recs {
		if r.Event == event {
			out = append(out, r)
		}
	}
	return out
}

func (e *mitmEnv) url(path string) string { return "https://example.com:" + e.port + path }

func (e *mitmEnv) client(h2 bool) *http.Client {
	pu, _ := url.Parse("http://" + e.addr)
	return &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(pu),
		TLSClientConfig:   &tls.Config{RootCAs: e.trustCA},
		ForceAttemptHTTP2: h2,
	}, Timeout: 10 * time.Second}
}

func (e *mitmEnv) tunnel(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	target := "example.com:" + e.port
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	return c
}

func (e *mitmEnv) tlsError(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, r := range e.log.records(t) {
			if r.Event == "tls_error" && strings.Contains(r.Error, want) {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("no tls_error containing %q in %+v", want, e.log.records(t))
}

func echoHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s host=%s body=%s", r.Proto, r.URL.Path, r.Host, body)
	})
}

func TestInterceptHTTP1AndHTTP2(t *testing.T) {
	e := newMITM(t, echoHandler())
	for _, c := range []struct {
		h2    bool
		proto string
	}{{false, "HTTP/1.1"}, {true, "HTTP/2.0"}} {
		resp, err := e.client(c.h2).Post(e.url("/v1/messages?x=1"), "text/plain", strings.NewReader("hi"))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := fmt.Sprintf("%s /v1/messages host=example.com:%s body=hi", c.proto, e.port)
		if resp.Proto != c.proto || string(body) != want {
			t.Errorf("client %s, body %q, want %q", resp.Proto, body, want)
		}
		if resp.TLS.PeerCertificates[0].Issuer.CommonName != "sbrt per-run CA" {
			t.Errorf("client saw issuer %s", resp.TLS.PeerCertificates[0].Issuer)
		}
	}
	all := e.log.records(t)
	recs, conns := events(all, "request"), events(all, "connect")
	if len(recs) != 2 || len(conns) != 2 {
		t.Fatalf("records: %+v", all)
	}
	for i, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		r := recs[i]
		if r.Method != "POST" || r.Status != 200 || r.Proto != proto ||
			r.URL != e.url("/v1/messages?x=1") || r.Target != "example.com:"+e.port || r.Client.id != conns[i].Client.id {
			t.Errorf("record %d: %+v", i, r)
		}
		c := conns[i]
		if c.TLS != "TLS 1.3" || c.Addr != "127.0.0.1:"+e.port || c.ALPN != map[bool]string{false: "", true: "h2"}[i == 1] {
			t.Errorf("connect %d: %+v", i, c)
		}
	}
	if recs[0].Client.id == recs[1].Client.id {
		t.Error("separate client connections share a conn id")
	}
}

func TestInterceptStreams(t *testing.T) {
	release := make(chan struct{})
	e := newMITM(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "data: second\n\n")
	}))
	defer close(release)
	resp, err := e.client(false).Get(e.url("/stream"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(resp.Body).ReadString('\n')
		got <- line
	}()
	select {
	case line := <-got:
		if line != "data: first\n" {
			t.Errorf("got %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first event was held back until the response finished")
	}
}

func TestInterceptRedialsAfterUpstreamCloses(t *testing.T) {
	e := newMITM(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		io.WriteString(w, "ok")
	}))
	c := e.client(false)
	for i := 0; i < 3; i++ {
		resp, err := c.Get(e.url("/"))
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("request %d: status %d", i, resp.StatusCode)
		}
	}
}

func TestInterceptUntrustedUpstream(t *testing.T) {
	e := newMITM(t, echoHandler())
	e.proxy.Roots = x509.NewCertPool()
	if _, err := e.client(false).Get(e.url("/")); err == nil {
		t.Fatal("request succeeded through an upstream the proxy can't verify")
	}
	e.tlsError(t, "upstream: tls: failed to verify certificate")
}

func TestInterceptClientDistrustsCA(t *testing.T) {
	e := newMITM(t, echoHandler())
	e.trustCA = x509.NewCertPool()
	if _, err := e.client(false).Get(e.url("/")); err == nil {
		t.Fatal("client accepted a leaf from a CA it doesn't trust")
	}
	e.tlsError(t, "bad certificate")
}

func TestInterceptSNIMismatch(t *testing.T) {
	e := newMITM(t, echoHandler())
	tc := tls.Client(e.tunnel(t), &tls.Config{ServerName: "evil.com", InsecureSkipVerify: true})
	if err := tc.Handshake(); err == nil {
		t.Error("handshake succeeded with SNI for another host")
	}
	tc.Close()
	e.tlsError(t, "SNI evil.com doesn't match")
}

func TestInterceptNonHTTPALPN(t *testing.T) {
	e := newMITM(t, echoHandler())
	tc := tls.Client(e.tunnel(t), &tls.Config{ServerName: "example.com", RootCAs: e.trustCA, NextProtos: []string{"imap"}})
	if err := tc.Handshake(); err == nil {
		t.Error("handshake succeeded with a non-HTTP ALPN")
	}
	tc.Close()
	e.tlsError(t, "non-HTTP protocols [imap]")
}

func TestInterceptHostMismatch(t *testing.T) {
	e := newMITM(t, echoHandler())
	for _, h2 := range []bool{false, true} {
		for _, host := range []string{"evil.com", "example.com:1"} {
			req, _ := http.NewRequest("GET", e.url("/"), nil)
			req.Host = host
			resp, err := e.client(h2).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusMisdirectedRequest || !strings.Contains(string(body), "doesn't match") {
				t.Errorf("h2 %v, Host %s: %d %q", h2, host, resp.StatusCode, body)
			}
		}
	}
	req, _ := http.NewRequest("GET", e.url("/"), nil)
	req.Host = "EXAMPLE.com."
	resp, err := e.client(false).Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Errorf("case and trailing dot: %v %v", resp, err)
	}
}

func TestInterceptUpgrade(t *testing.T) {
	e := newMITM(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "echo" {
			http.Error(w, "want upgrade", 400)
			return
		}
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "echo")
		w.WriteHeader(http.StatusSwitchingProtocols)
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.Flush()
		io.Copy(conn, brw)
	}))
	tc := tls.Client(e.tunnel(t), &tls.Config{ServerName: "example.com", RootCAs: e.trustCA, NextProtos: []string{"http/1.1"}})
	defer tc.Close()
	fmt.Fprintf(tc, "GET /ws HTTP/1.1\r\nHost: example.com:%s\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n", e.port)
	r := bufio.NewReader(tc)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	fmt.Fprint(tc, "ping\n")
	tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, err := r.ReadString('\n'); line != "ping\n" {
		t.Errorf("echo after upgrade: %q %v", line, err)
	}
}

func TestPlainHTTPLogged(t *testing.T) {
	backend := httptest.NewServer(echoHandler())
	defer backend.Close()
	_, port, _ := net.SplitHostPort(backend.Listener.Addr().String())
	log := &syncBuffer{}
	p := &Proxy{
		Allow:    patterns(t, "app.test", "127.0.0.1"),
		Resolver: (&fakeDNS{records: map[string][]string{"app.test": {"127.0.0.1"}}}).resolve,
		NetLog:   &NetLog{Out: jsonlog.NewWriter(log), BodyLimit: DefaultBodyLimit},
	}
	pu, _ := url.Parse("http://" + startProxy(t, p))
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	for _, u := range []string{"http://app.test:" + port + "/a", "http://other.test/b"} {
		resp, err := c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	all := log.records(t)
	recs, denies := events(all, "request"), events(all, "deny")
	if len(recs) != 2 || recs[0].Status != 200 || recs[0].URL != "http://app.test:"+port+"/a" ||
		recs[1].Status != http.StatusForbidden || !strings.Contains(recs[1].Error, "not in allow list") {
		t.Errorf("records: %+v", all)
	}
	if len(denies) != 1 || denies[0].Target != "other.test:80" || denies[0].Client.id != recs[1].Client.id {
		t.Errorf("deny records: %+v", denies)
	}
}

func TestInterceptLogsHeadersAndBodies(t *testing.T) {
	big := strings.Repeat("x", DefaultBodyLimit+100)
	e := newMITM(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		switch r.URL.Path {
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(gzipped(`{"ok":true}`))
		case "/big":
			io.WriteString(w, big)
		}
	}))
	c := e.client(true)
	req, _ := http.NewRequest("POST", e.url("/gzip?key=sekrit"), strings.NewReader(`{"prompt":"hi"}`))
	req.Header.Set("X-Api-Key", "sk-ant-123")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(raw, gzipped(`{"ok":true}`)) || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("the response should pass through still compressed: %q", raw)
	}
	resp, err = c.Get(e.url("/big"))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if n != int64(len(big)) {
		t.Errorf("client got %d bytes", n)
	}

	recs := events(e.log.records(t), "request")
	if len(recs) != 2 {
		t.Fatalf("records: %+v", recs)
	}
	r := recs[0]
	if r.URL != e.url("/gzip?key=<redacted 6 bytes>") || r.ReqHeaders.Get("X-Api-Key") != "<redacted 10 bytes>" ||
		r.ReqHeaders.Get("Content-Type") != "application/json" {
		t.Errorf("request: %s %v", r.URL, r.ReqHeaders)
	}
	if r.ReqBody == nil || r.ReqBody.Text != `{"prompt":"hi"}` || r.ReqBody.Size != 15 {
		t.Errorf("request body: %+v", r.ReqBody)
	}
	if r.RespHeaders.Get("Content-Encoding") != "gzip" || r.RespBody == nil || r.RespBody.Text != `{"ok":true}` {
		t.Errorf("response: %v %+v", r.RespHeaders, r.RespBody)
	}
	r = recs[1]
	if r.ReqBody != nil || r.RespBody == nil || r.RespBody.Size != int64(len(big)) || !r.RespBody.Truncated ||
		len(r.RespBody.Text) != DefaultBodyLimit {
		t.Errorf("big response: %+v", r.RespBody)
	}
}

func TestPassthrough(t *testing.T) {
	e := newMITM(t, echoHandler())
	e.proxy.Passthrough = patterns(t, "example.com:"+e.port)
	pool := x509.NewCertPool()
	pool.AddCert(e.upstream.Certificate())
	e.trustCA = pool
	c := e.client(false)
	resp, err := c.Get(e.url("/pinned"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "/pinned") || resp.TLS.PeerCertificates[0].Issuer.CommonName == "sbrt per-run CA" {
		t.Errorf("body %q, issuer %s", body, resp.TLS.PeerCertificates[0].Issuer)
	}
	c.Transport.(*http.Transport).CloseIdleConnections()

	var tunnels []netRecord
	deadline := time.Now().Add(5 * time.Second)
	for len(tunnels) == 0 && time.Now().Before(deadline) {
		tunnels = events(e.log.records(t), "tunnel")
		time.Sleep(10 * time.Millisecond)
	}
	all := e.log.records(t)
	if len(events(all, "request")) != 0 || len(events(all, "connect")) != 0 {
		t.Errorf("passthrough traffic was decrypted: %+v", all)
	}
	if len(tunnels) != 1 || tunnels[0].Target != "example.com:"+e.port || tunnels[0].Sent == 0 || tunnels[0].Received == 0 {
		t.Errorf("tunnels: %+v", tunnels)
	}
}

func TestPassthroughMatch(t *testing.T) {
	p := &Proxy{Passthrough: patterns(t, "*.pinned.com", "bank.com:443", "10.0.0.0/8")}
	for _, c := range []struct {
		host, port string
		want       bool
	}{
		{"api.pinned.com", "443", true},
		{"API.Pinned.com.", "8443", true},
		{"pinned.com", "443", false},
		{"bank.com", "443", true},
		{"bank.com", "8443", false},
		{"10.1.2.3", "443", true},
		{"11.1.2.3", "443", false},
		{"other.com", "443", false},
	} {
		if got := p.passthrough(c.host, c.port); got != c.want {
			t.Errorf("%s:%s: got %v", c.host, c.port, got)
		}
	}
}

func TestInterceptTunnelsNonTLS(t *testing.T) {
	e := newMITM(t, echoHandler())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, "banner\n")
				line, _ := bufio.NewReader(c).ReadString('\n')
				io.WriteString(c, "echo "+line)
			}()
		}
	}()

	for _, clientFirst := range []bool{false, true} {
		c, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		target := l.Addr().String()
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("CONNECT: %v %v", resp, err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if clientFirst {
			io.WriteString(c, "hi\n")
		}
		start := time.Now()
		banner, _ := br.ReadString('\n')
		if d := time.Since(start); !clientFirst && d > 100*time.Millisecond {
			t.Errorf("server-first banner took %v", d)
		}
		if !clientFirst {
			io.WriteString(c, "hi\n")
		}
		echo, _ := br.ReadString('\n')
		c.Close()
		if banner != "banner\n" || echo != "echo hi\n" {
			t.Errorf("client first %v: banner %q, echo %q", clientFirst, banner, echo)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(events(e.log.records(t), "tunnel")) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	all := e.log.records(t)
	if len(events(all, "tunnel")) != 2 || len(events(all, "tls_error")) != 0 {
		t.Errorf("non-TLS tunnels should pass through: %+v", all)
	}
}
