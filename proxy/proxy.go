package proxy

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/leftmike/sbrt/policy"
)

type Proxy struct {
	Allow       []policy.HostPattern
	Deny        []policy.HostPattern
	Log         io.Writer
	Resolver    func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial        func(ctx context.Context, network, addr string) (net.Conn, error)
	CA          *CA
	Roots       *x509.CertPool
	NetLog      *NetLog
	Passthrough []policy.HostPattern
	// RelayPid waits for and returns the host pid of the sandbox's relay, whose
	// connections start with a preamble. Nil if it doesn't send one.
	RelayPid func() int

	conns   atomic.Uint64
	mu      sync.Mutex
	tunnels map[net.Conn]struct{}
	blocked map[string]int
	server  *http.Server
	closed  bool
}

type Decision struct {
	Allowed bool
	Reason  string
	Addrs   []netip.Addr
}

type deniedError struct {
	target string
	reason string
}

func (e *deniedError) Error() string {
	return fmt.Sprintf("sbrt: blocked %s (%s)", e.target, e.reason)
}

func (p *Proxy) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.Resolver != nil {
		return p.Resolver(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func (p *Proxy) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if p.Dial != nil {
		return p.Dial(ctx, network, addr)
	}
	d := net.Dialer{Timeout: 30 * time.Second}
	return d.DialContext(ctx, network, addr)
}

func (p *Proxy) ipAllowed(addr netip.Addr, port int) bool {
	for _, a := range p.Allow {
		if a.IsIP() && a.Match("", addr, port) {
			return true
		}
	}
	return false
}

func (p *Proxy) Decide(ctx context.Context, host string, port int) Decision {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	none := netip.Addr{}

	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if ok, by := policy.Allowed(p.Allow, p.Deny, host, addr, port); !ok {
			return Decision{Reason: denyReason(by)}
		}
		if Restricted(addr) && !p.ipAllowed(addr, port) {
			return Decision{Reason: fmt.Sprintf("private address %s; allow it with an IP or CIDR entry", addr)}
		}
		return Decision{Allowed: true, Reason: "allowed", Addrs: []netip.Addr{addr}}
	}

	for i := range p.Deny {
		if !p.Deny[i].IsIP() && p.Deny[i].Match(host, none, port) {
			return Decision{Reason: denyReason(&p.Deny[i])}
		}
	}
	var by *policy.HostPattern
	for i := range p.Allow {
		if !p.Allow[i].IsIP() && p.Allow[i].Match(host, none, port) {
			by = &p.Allow[i]
			break
		}
	}
	if by == nil {
		return Decision{Reason: "not in allow list"}
	}

	addrs, err := p.resolve(ctx, host)
	if err != nil {
		return Decision{Reason: fmt.Sprintf("lookup failed: %v", err)}
	}
	var ok []netip.Addr
	reason := "no addresses"
	for _, addr := range addrs {
		addr = addr.Unmap()
		if denied := matchIP(p.Deny, addr, port); denied != nil {
			reason = fmt.Sprintf("%s resolves to %s, %s", host, addr, denyReason(denied))
			continue
		}
		if Restricted(addr) && !p.ipAllowed(addr, port) {
			reason = fmt.Sprintf("%s resolves to private address %s; allow it with an IP or CIDR entry", host, addr)
			continue
		}
		ok = append(ok, addr)
	}
	if len(ok) == 0 {
		return Decision{Reason: reason}
	}
	return Decision{Allowed: true, Reason: "allowed by " + by.Raw, Addrs: ok}
}

func matchIP(pats []policy.HostPattern, addr netip.Addr, port int) *policy.HostPattern {
	for i := range pats {
		if pats[i].IsIP() && pats[i].Match("", addr, port) {
			return &pats[i]
		}
	}
	return nil
}

func denyReason(by *policy.HostPattern) string {
	if by == nil {
		return "not in allow list"
	}
	return fmt.Sprintf("denied by %s (%s)", by.Raw, by.Origin)
}

func (p *Proxy) logf(format string, args ...any) {
	if p.Log != nil {
		fmt.Fprintf(p.Log, "sbrt: "+format+"\n", args...)
	}
}

func (p *Proxy) connect(ctx context.Context, hostport string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, &deniedError{hostport, "invalid host:port"}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, &deniedError{hostport, "invalid port"}
	}

	d := p.Decide(ctx, host, port)
	if !d.Allowed {
		p.mu.Lock()
		if p.blocked == nil {
			p.blocked = map[string]int{}
		}
		p.blocked[net.JoinHostPort(host, portStr)]++
		p.mu.Unlock()
		p.logf("deny %s (%s)", hostport, d.Reason)
		p.NetLog.write(netRecord{Time: time.Now(), Client: connOf(ctx), Event: "deny", Target: hostport, Error: d.Reason})
		return nil, &deniedError{hostport, d.Reason}
	}

	var lastErr error
	for _, addr := range d.Addrs {
		conn, err := p.dial(ctx, "tcp", netip.AddrPortFrom(addr, uint16(port)).String())
		if err == nil {
			p.logf("allow %s via %s (%s)", hostport, addr, d.Reason)
			return conn, nil
		}
		lastErr = err
	}
	p.logf("allow %s, but connect failed: %v", hostport, lastErr)
	return nil, lastErr
}

func (p *Proxy) Blocked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	hosts := make([]string, 0, len(p.blocked))
	for h := range p.blocked {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool {
		ci, cj := p.blocked[hosts[i]], p.blocked[hosts[j]]
		if ci != cj {
			return ci > cj
		}
		return hosts[i] < hosts[j]
	})
	return hosts
}

func Summary(blocked []string, limit int) string {
	if len(blocked) == 0 {
		return ""
	}
	noun := "hosts"
	if len(blocked) == 1 {
		noun = "host"
	}
	shown := blocked
	more := ""
	if len(shown) > limit {
		shown = shown[:limit]
		more = ", …"
	}
	return fmt.Sprintf("sbrt: blocked %d %s: %s%s", len(blocked), noun, strings.Join(shown, ", "), more)
}

func (p *Proxy) Serve(l net.Listener) error {
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL = r.In.URL
			r.Out.Host = r.In.Host
		},
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return p.connect(ctx, addr)
			},
			ForceAttemptHTTP2:     false,
			DisableCompression:    true,
			MaxIdleConns:          32,
			IdleConnTimeout:       90 * time.Second,
			ResponseHeaderTimeout: 0,
		},
		ModifyResponse: recordStatus,
		ErrorHandler:   recordError,
	}
	srv := &http.Server{
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			client, _ := c.(*clientConn)
			return context.WithValue(ctx, connKey{}, connInfo{p.conns.Add(1), client})
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				p.handleConnect(w, r)
				return
			}
			if !r.URL.IsAbs() || r.URL.Scheme != "http" {
				http.Error(w, "sbrt: the proxy only accepts absolute http:// URLs and CONNECT", http.StatusBadRequest)
				return
			}
			if r.URL.Port() == "" {
				r.URL.Host = net.JoinHostPort(r.URL.Hostname(), "80")
			}
			x, r := p.begin(r, r.URL.Host, r.URL.String())
			rp.ServeHTTP(w, r)
			p.finish(x)
		}),
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          nil,
	}
	if p.RelayPid != nil {
		l = clientListener{l, p.RelayPid}
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		l.Close()
		return nil
	}
	p.server = srv
	p.mu.Unlock()
	err := srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close may run before Serve has started; Serve then returns at once. It also
// closes open tunnels, which http.Server.Close leaves alone once hijacked.
func (p *Proxy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for c := range p.tunnels {
		c.Close()
	}
	p.tunnels = nil
	if p.server == nil {
		return nil
	}
	return p.server.Close()
}

func (p *Proxy) track(conns ...net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	if p.tunnels == nil {
		p.tunnels = map[net.Conn]struct{}{}
	}
	for _, c := range conns {
		p.tunnels[c] = struct{}{}
	}
	return true
}

func (p *Proxy) untrack(conns ...net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range conns {
		delete(p.tunnels, c)
	}
}

func writeError(w http.ResponseWriter, err error) {
	var de *deniedError
	if errors.As(err, &de) {
		http.Error(w, de.Error(), http.StatusForbidden)
		return
	}
	http.Error(w, "sbrt: "+err.Error(), http.StatusBadGateway)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	upstream, err := p.connect(r.Context(), r.Host)
	if err != nil {
		writeError(w, err)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "sbrt: hijacking not supported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	if !p.track(client, upstream) {
		client.Close()
		upstream.Close()
		return
	}
	defer p.untrack(client, upstream)
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		client.Close()
		upstream.Close()
		return
	}
	host, port, _ := net.SplitHostPort(r.Host)
	upR := bufio.NewReader(upstream)
	if p.CA != nil && !p.passthrough(host, port) && startsTLS(client, buf.Reader, upstream, upR) {
		var c, u net.Conn = client, upstream
		if buf.Reader.Buffered() > 0 {
			c = &bufConn{Conn: client, r: buf.Reader}
		}
		if upR.Buffered() > 0 {
			u = &bufConn{Conn: upstream, r: upR}
		}
		p.intercept(connOf(r.Context()), c, u, host, port)
		return
	}
	start := time.Now()
	sent, received := splice(client, buf.Reader, upstream, upR)
	p.NetLog.write(netRecord{Time: start, Client: connOf(r.Context()), Event: "tunnel", Target: r.Host,
		Addr: upstream.RemoteAddr().String(), Sent: sent, Received: received, Millis: time.Since(start).Milliseconds()})
}

// startsTLS waits for either side to send and reports whether the client spoke
// first with a TLS handshake record. A TLS server never speaks first, so data
// from upstream first means a server-speaks-first protocol. Bytes peeked by
// the side that loses the race stay in its reader.
func startsTLS(client net.Conn, clientR *bufio.Reader, upstream net.Conn, upstreamR *bufio.Reader) bool {
	type peek struct {
		client bool
		b      []byte
		err    error
	}
	ch := make(chan peek, 2)
	go func() { b, err := clientR.Peek(1); ch <- peek{true, b, err} }()
	go func() { b, err := upstreamR.Peek(1); ch <- peek{false, b, err} }()
	first := <-ch
	if first.client {
		upstream.SetReadDeadline(time.Now())
	} else {
		client.SetReadDeadline(time.Now())
	}
	<-ch
	client.SetReadDeadline(time.Time{})
	upstream.SetReadDeadline(time.Time{})
	return first.client && first.err == nil && first.b[0] == 0x16
}

func (p *Proxy) passthrough(host, port string) bool {
	n, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	addr, _ := netip.ParseAddr(host)
	for _, pt := range p.Passthrough {
		if pt.Match(host, addr.Unmap(), n) {
			return true
		}
	}
	return false
}

func splice(client net.Conn, clientR io.Reader, upstream net.Conn, upstreamR io.Reader) (sent, received int64) {
	done := make(chan struct{}, 2)
	go func() {
		sent, _ = io.Copy(upstream, clientR)
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		received, _ = io.Copy(client, upstreamR)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
	client.Close()
	upstream.Close()
	return sent, received
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		c.Close()
	}
}
