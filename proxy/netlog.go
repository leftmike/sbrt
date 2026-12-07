package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const DefaultBodyLimit = 128 << 10

type NetLog struct {
	Out       io.Writer
	BodyLimit int

	mu       sync.Mutex
	requests map[string]int
	tunnels  map[string]int
	failures map[string]string
}

type netRecord struct {
	Time        time.Time   `json:"time"`
	Type        string      `json:"type"`
	Conn        uint64      `json:"conn"`
	Event       string      `json:"event"`
	Target      string      `json:"target"`
	Addr        string      `json:"addr,omitempty"`
	TLS         string      `json:"tls,omitempty"`
	ALPN        string      `json:"alpn,omitempty"`
	Proto       string      `json:"proto,omitempty"`
	Method      string      `json:"method,omitempty"`
	URL         string      `json:"url,omitempty"`
	Status      int         `json:"status,omitempty"`
	ReqHeaders  http.Header `json:"req_headers,omitempty"`
	RespHeaders http.Header `json:"resp_headers,omitempty"`
	ReqBody     *body       `json:"req_body,omitempty"`
	RespBody    *body       `json:"resp_body,omitempty"`
	Sent        int64       `json:"sent,omitempty"`
	Received    int64       `json:"received,omitempty"`
	Error       string      `json:"error,omitempty"`
	Millis      int64       `json:"ms,omitempty"`
}

type body struct {
	Size      int64  `json:"size"`
	Text      string `json:"text,omitempty"`
	Base64    string `json:"base64,omitempty"`
	Encoding  string `json:"encoding,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

func (l *NetLog) write(r netRecord) {
	if l == nil || l.Out == nil {
		return
	}
	r.Type = "net"
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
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
	l.Out.Write(append(b, '\n'))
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
		if redactedHeaders[http.CanonicalHeaderKey(k)] || secretName(k) {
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
