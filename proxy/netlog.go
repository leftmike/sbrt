package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/leftmike/sbrt/jsonlog"
)

const DefaultBodyLimit = 128 << 10

type NetLog struct {
	Out       *jsonlog.Writer
	BodyLimit int

	mu       sync.Mutex
	requests map[string]int
	tunnels  map[string]int
	failures map[string]string
}

type netRecord struct {
	Time        time.Time
	Client      connInfo
	Event       string
	Target      string
	Addr        string
	TLS         string
	ALPN        string
	Proto       string
	Method      string
	URL         string
	Status      int
	ReqHeaders  http.Header
	RespHeaders http.Header
	ReqBody     *body
	RespBody    *body
	Sent        int64
	Received    int64
	Error       string
	Millis      int64
}

type body struct {
	Size      int64
	Text      string
	Base64    string
	Encoding  string
	Truncated bool
}

func (l *NetLog) write(r netRecord) {
	if l == nil || l.Out == nil {
		return
	}
	l.mu.Lock()
	switch r.Event {
	case "request":
		if l.requests == nil {
			l.requests = map[string]int{}
		}
		l.requests[strings.TrimSuffix(r.Target, ":443")]++
	case "tunnel":
		if l.tunnels == nil {
			l.tunnels = map[string]int{}
		}
		l.tunnels[strings.TrimSuffix(r.Target, ":443")]++
	case "tls_error":
		if l.failures == nil {
			l.failures = map[string]string{}
		}
		l.failures[strings.TrimSuffix(r.Target, ":443")] = r.Error
	}
	l.mu.Unlock()
	sev, attrs := r.attrs()
	l.Out.Emit("sbrt.net."+r.Event, r.Time, sev, attrs...)
}

func hostPort(host, port string, hp string) []jsonlog.Attr {
	h, p, err := net.SplitHostPort(hp)
	if err != nil {
		return []jsonlog.Attr{jsonlog.Str(host, hp)}
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return []jsonlog.Attr{jsonlog.Str(host, hp)}
	}
	return []jsonlog.Attr{jsonlog.Str(host, h), jsonlog.Int(port, int64(n))}
}

func headerAttrs(prefix string, h http.Header) []jsonlog.Attr {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	attrs := make([]jsonlog.Attr, len(keys))
	for i, k := range keys {
		attrs[i] = jsonlog.Strs(prefix+strings.ToLower(k), h[k])
	}
	return attrs
}

func (b *body) attr(key string) jsonlog.Attr {
	kvs := []jsonlog.Attr{jsonlog.Int("size", b.Size)}
	if b.Text != "" {
		kvs = append(kvs, jsonlog.Str("text", b.Text))
	}
	if b.Base64 != "" {
		kvs = append(kvs, jsonlog.Str("base64", b.Base64))
	}
	if b.Encoding != "" {
		kvs = append(kvs, jsonlog.Str("encoding", b.Encoding))
	}
	if b.Truncated {
		kvs = append(kvs, jsonlog.Bool("truncated", true))
	}
	return jsonlog.KVs(key, kvs...)
}

func (r *netRecord) attrs() (jsonlog.Severity, []jsonlog.Attr) {
	attrs := []jsonlog.Attr{jsonlog.Int("sbrt.conn", int64(r.Client.id))}
	if pid := r.Client.pid(); pid != 0 {
		attrs = append(attrs, jsonlog.Int("process.pid", int64(pid)))
	}
	attrs = append(attrs, hostPort("server.address", "server.port", r.Target)...)
	if r.Addr != "" {
		attrs = append(attrs, hostPort("network.peer.address", "network.peer.port", r.Addr)...)
	}
	if v, ok := strings.CutPrefix(r.TLS, "TLS "); ok {
		attrs = append(attrs, jsonlog.Str("tls.protocol.name", "tls"), jsonlog.Str("tls.protocol.version", v))
	} else if r.TLS != "" {
		attrs = append(attrs, jsonlog.Str("tls.protocol.version", r.TLS))
	}
	if r.ALPN != "" {
		attrs = append(attrs, jsonlog.Str("tls.next_protocol", r.ALPN))
	}
	if v, ok := strings.CutPrefix(r.Proto, "HTTP/"); ok {
		attrs = append(attrs, jsonlog.Str("network.protocol.name", "http"), jsonlog.Str("network.protocol.version", v))
	} else if r.Proto != "" {
		attrs = append(attrs, jsonlog.Str("network.protocol.name", r.Proto))
	}
	if r.Method != "" {
		attrs = append(attrs, jsonlog.Str("http.request.method", r.Method))
	}
	if r.URL != "" {
		attrs = append(attrs, jsonlog.Str("url.full", r.URL))
	}
	if r.Status != 0 {
		attrs = append(attrs, jsonlog.Int("http.response.status_code", int64(r.Status)))
	}
	attrs = append(attrs, headerAttrs("http.request.header.", r.ReqHeaders)...)
	attrs = append(attrs, headerAttrs("http.response.header.", r.RespHeaders)...)
	if r.ReqBody != nil {
		attrs = append(attrs, r.ReqBody.attr("sbrt.http.request.body"))
	}
	if r.RespBody != nil {
		attrs = append(attrs, r.RespBody.attr("sbrt.http.response.body"))
	}
	if r.Sent != 0 {
		attrs = append(attrs, jsonlog.Int("sbrt.bytes_sent", r.Sent))
	}
	if r.Received != 0 {
		attrs = append(attrs, jsonlog.Int("sbrt.bytes_received", r.Received))
	}
	if r.Millis != 0 {
		attrs = append(attrs, jsonlog.Int("sbrt.duration_ms", r.Millis))
	}
	sev := jsonlog.Info
	if r.Error != "" {
		attrs = append(attrs, jsonlog.Str("error.message", r.Error))
		sev = jsonlog.Warn
	}
	return sev, attrs
}

func (l *NetLog) Summary(limit int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var lines []string
	if total, hosts, list := counted(l.requests, limit); total > 0 {
		lines = append(lines, fmt.Sprintf("sbrt: %d %s to %d %s: %s", total, plural(total, "request"),
			hosts, plural(hosts, "host"), list))
	}
	if total, hosts, list := counted(l.tunnels, limit); total > 0 {
		lines = append(lines, fmt.Sprintf("sbrt: %d passthrough %s to %d %s: %s", total, plural(total, "tunnel"),
			hosts, plural(hosts, "host"), list))
	}
	return lines
}

func (l *NetLog) Failures(limit int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.failures) > 0 {
		hosts := make([]string, 0, len(l.failures))
		for h := range l.failures {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		var parts []string
		for i, h := range hosts {
			if i == limit {
				parts = append(parts, "…")
				break
			}
			parts = append(parts, fmt.Sprintf("%s (%s)", h, l.failures[h]))
		}
		return fmt.Sprintf("sbrt: TLS interception failed for %d %s: %s; clients that pin certificates"+
			" or ignore SSL_CERT_FILE need passthrough", len(hosts), plural(len(hosts), "host"), strings.Join(parts, ", "))
	}
	return ""
}

func counted(counts map[string]int, limit int) (int, int, string) {
	total := 0
	hosts := make([]string, 0, len(counts))
	for h, n := range counts {
		total += n
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool {
		ni, nj := counts[hosts[i]], counts[hosts[j]]
		return ni > nj || ni == nj && hosts[i] < hosts[j]
	})
	var parts []string
	for i, h := range hosts {
		if i == limit {
			parts = append(parts, "…")
			break
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", h, counts[h]))
	}
	return total, len(hosts), strings.Join(parts, ", ")
}

func plural(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

var redactedHeaders = map[string]bool{
	"Authorization": true, "Proxy-Authorization": true, "Cookie": true, "Set-Cookie": true, "X-Api-Key": true,
}

// plainHeaders are kept despite their names.
var plainHeaders = map[string]bool{"X-Claude-Code-Session-Id": true}

var secretWords = []string{"token", "secret", "key", "password", "auth", "sig", "session", "credential"}

func secretName(name string) bool {
	name = strings.ToLower(name)
	for _, w := range secretWords {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

func redacted(v string) string { return fmt.Sprintf("<redacted %d bytes>", len(v)) }

func redactHeaders(h http.Header) http.Header {
	if len(h) == 0 {
		return nil
	}
	out := make(http.Header, len(h))
	for k, vs := range h {
		name := http.CanonicalHeaderKey(k)
		if !plainHeaders[name] && (redactedHeaders[name] || secretName(k)) {
			rs := make([]string, len(vs))
			for i, v := range vs {
				rs[i] = redacted(v)
			}
			out[k] = rs
		} else {
			out[k] = append([]string(nil), vs...)
		}
	}
	return out
}

func redactURL(u string) string {
	base, query, ok := strings.Cut(u, "?")
	if !ok {
		return u
	}
	parts := strings.Split(query, "&")
	for i, p := range parts {
		k, v, _ := strings.Cut(p, "=")
		name, err := url.QueryUnescape(k)
		if err != nil {
			name = k
		}
		if secretName(name) {
			parts[i] = k + "=" + redacted(v)
		}
	}
	return base + "?" + strings.Join(parts, "&")
}

// capture keeps the first limit bytes that pass through it and counts the rest.
type capture struct {
	limit int
	mu    sync.Mutex
	buf   bytes.Buffer
	n     int64
}

func (c *capture) add(p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n += int64(len(p))
	if room := c.limit - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(room, len(p))])
	}
}

type captureBody struct {
	io.ReadCloser
	c *capture
}

func (b *captureBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.c.add(p[:n])
	return n, err
}

func (c *capture) body(encoding string) *body {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == 0 {
		return nil
	}
	b := &body{Size: c.n, Truncated: c.n > int64(c.buf.Len())}
	if c.limit == 0 {
		return &body{Size: c.n}
	}
	data := c.buf.Bytes()
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
	case "gzip", "x-gzip":
		if zr, err := gzip.NewReader(bytes.NewReader(data)); err == nil {
			plain, err := io.ReadAll(io.LimitReader(zr, int64(c.limit)+1))
			if err != nil && len(plain) == 0 {
				b.Encoding = encoding
				break
			}
			if len(plain) > c.limit {
				plain = plain[:c.limit]
				b.Truncated = true
			} else if err != nil {
				b.Truncated = true
			}
			data = plain
		} else {
			b.Encoding = encoding
		}
	default:
		b.Encoding = encoding
	}
	if b.Encoding == "" {
		text := data
		if b.Truncated {
			for i := 0; i < utf8.UTFMax && len(text) > 0 && !utf8.Valid(text); i++ {
				text = text[:len(text)-1]
			}
		}
		if utf8.Valid(text) {
			b.Text = string(text)
			return b
		}
	}
	b.Base64 = base64.StdEncoding.EncodeToString(data)
	return b
}
