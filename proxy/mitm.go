package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"
)

const handshakeTimeout = 30 * time.Second

var httpProtos = []string{"h2", "http/1.1"}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(b []byte) (int, error) { return c.r.Read(b) }

type oneConnListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type exchangeKey struct{}

type connKey struct{}

func connID(ctx context.Context) uint64 {
	id, _ := ctx.Value(connKey{}).(uint64)
	return id
}

func recordStatus(resp *http.Response) error {
	if x, ok := resp.Request.Context().Value(exchangeKey{}).(*exchange); ok {
		x.status = resp.StatusCode
	}
	return nil
}

func recordError(w http.ResponseWriter, r *http.Request, err error) {
	if x, ok := r.Context().Value(exchangeKey{}).(*exchange); ok {
		x.err = err
	}
	writeError(w, err)
}

type exchange struct {
	status int
	err    error
}

func sameHost(a, b string) bool {
	norm := func(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }
	return norm(a) == norm(b)
}

func (p *Proxy) upstreamTLS(host string, protos []string) *tls.Config {
	return &tls.Config{ServerName: host, RootCAs: p.Roots, NextProtos: protos, MinVersion: tls.VersionTLS12}
}

// intercept terminates the client's TLS with a leaf from the CA and opens TLS
// to the upstream itself, verified against the host's roots for the CONNECT
// host. The upstream handshake runs inside the client's, so its ALPN choice is
// what the client gets, and a bad upstream certificate fails the client's
// handshake instead of being papered over.
func (p *Proxy) intercept(conn uint64, client net.Conn, upstream net.Conn, host, port string) {
	target := net.JoinHostPort(host, port)
	fail := func(err error) {
		p.logf("tls %s: %v", target, err)
		p.NetLog.write(netRecord{Time: time.Now(), Conn: conn, Event: "tls_error", Target: target, Error: err.Error()})
	}

	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	var up *tls.Conn
	srvConf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "" && !sameHost(hello.ServerName, host) {
				return nil, fmt.Errorf("SNI %s doesn't match the CONNECT host", hello.ServerName)
			}
			var protos []string
			for _, want := range httpProtos {
				for _, offered := range hello.SupportedProtos {
					if offered == want {
						protos = append(protos, want)
					}
				}
			}
			if len(hello.SupportedProtos) > 0 && len(protos) == 0 {
				return nil, fmt.Errorf("client offered only non-HTTP protocols %v; add the host to passthrough", hello.SupportedProtos)
			}
			up = tls.Client(upstream, p.upstreamTLS(host, protos))
			if err := up.HandshakeContext(ctx); err != nil {
				return nil, fmt.Errorf("upstream: %w", err)
			}
			leaf, err := p.CA.Leaf(host)
			if err != nil {
				return nil, err
			}
			conf := &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS12}
			if proto := up.ConnectionState().NegotiatedProtocol; proto != "" {
				conf.NextProtos = []string{proto}
			}
			return conf, nil
		},
	}
	tc := tls.Server(client, srvConf)
	if err := tc.HandshakeContext(ctx); err != nil {
		fail(err)
		tc.Close()
		upstream.Close()
		return
	}
	proto := tc.ConnectionState().NegotiatedProtocol

	var mu sync.Mutex
	first := up
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			c := first
			first = nil
			mu.Unlock()
			if c != nil {
				return c, nil
			}
			raw, err := p.connect(ctx, target)
			if err != nil {
				return nil, err
			}
			var protos []string
			if proto != "" {
				protos = []string{proto}
			}
			c = tls.Client(raw, p.upstreamTLS(host, protos))
			if err := c.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return c, nil
		},
		ForceAttemptHTTP2:  proto == "h2",
		DisableCompression: true,
		MaxIdleConns:       4,
		IdleConnTimeout:    90 * time.Second,
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme = "https"
			r.Out.URL.Host = target
			r.Out.Host = r.In.Host
		},
		Transport:      tr,
		FlushInterval:  -1,
		ModifyResponse: recordStatus,
		ErrorHandler:   recordError,
	}

	l := &oneConnListener{conn: tc, done: make(chan struct{})}
	var closeOnce sync.Once
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p.serveIntercepted(conn, target, host, port, rp, w, r)
		}),
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateClosed || s == http.StateHijacked {
				closeOnce.Do(func() { close(l.done) })
			}
		},
		ReadHeaderTimeout: handshakeTimeout,
	}
	srv.Serve(l)
	tr.CloseIdleConnections()
	mu.Lock()
	if first != nil {
		first.Close()
	}
	mu.Unlock()
}

func (p *Proxy) serveIntercepted(conn uint64, target, host, port string, rp *httputil.ReverseProxy,
	w http.ResponseWriter, r *http.Request) {
	rec := netRecord{Time: time.Now(), Conn: conn, Event: "request", Target: target, Proto: r.Proto, Method: r.Method,
		URL: "https://" + strings.TrimSuffix(target, ":443") + r.URL.RequestURI()}
	if r.Host == "" {
		r.Host = target
	}
	h, pt, err := net.SplitHostPort(r.Host)
	if err != nil {
		h, pt = r.Host, port
	}
	if !sameHost(h, host) || pt != port {
		err := fmt.Errorf("Host %s doesn't match the CONNECT target %s", r.Host, target)
		rec.Status, rec.Error = http.StatusMisdirectedRequest, err.Error()
		p.NetLog.write(rec)
		p.logf("deny %s: %v", target, err)
		http.Error(w, "sbrt: "+err.Error(), http.StatusMisdirectedRequest)
		return
	}

	x := &exchange{}
	rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), exchangeKey{}, x)))
	p.finish(rec, x)
}

func (p *Proxy) finish(rec netRecord, x *exchange) {
	rec.Status, rec.Millis = x.status, time.Since(rec.Time).Milliseconds()
	if x.err != nil {
		rec.Error = x.err.Error()
		var de *deniedError
		if errors.As(x.err, &de) {
			rec.Status = http.StatusForbidden
		} else {
			rec.Status = http.StatusBadGateway
		}
	}
	p.NetLog.write(rec)
}
