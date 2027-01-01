package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/jsonlog"
)

func TestRedactHeaders(t *testing.T) {
	h := http.Header{
		"Authorization":                  {"Bearer sk-123"},
		"X-Api-Key":                      {"sk-ant-abc"},
		"Cookie":                         {"a=b"},
		"Set-Cookie":                     {"s=1", "t=2"},
		"X-Goog-Session-Id":              {"xyz"},
		"Session-Id":                     {"abc"},
		"X-Claude-Code-Session-Id-Token": {"abc"},
		"X-Claude-Code-Session-Id":       {"0123-4567"},
		"X-Csrf-Token":                   {"tok"},
		"Anthropic-Version":              {"2023-06-01"},
		"Content-Type":                   {"application/json"},
	}
	got := redactHeaders(h)
	for _, k := range []string{"Authorization", "X-Api-Key", "Cookie", "Set-Cookie", "X-Goog-Session-Id", "X-Csrf-Token",
		"Session-Id", "X-Claude-Code-Session-Id-Token"} {
		for i, v := range got[k] {
			if v != fmt.Sprintf("<redacted %d bytes>", len(h[k][i])) {
				t.Errorf("%s: %q", k, v)
			}
		}
	}
	if got.Get("X-Claude-Code-Session-Id") != "0123-4567" {
		t.Errorf("Claude's session ID was redacted: %v", got)
	}
	if got.Get("Anthropic-Version") != "2023-06-01" || got.Get("Content-Type") != "application/json" {
		t.Errorf("harmless headers changed: %v", got)
	}
	if h.Get("Authorization") != "Bearer sk-123" {
		t.Error("the request's own headers were modified")
	}
}

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://x.com/a":             "https://x.com/a",
		"https://x.com/a?q=1&page=2":  "https://x.com/a?q=1&page=2",
		"https://x.com/a?api_key=abc": "https://x.com/a?api_key=<redacted 3 bytes>",
		"https://x.com/a?q=1&access_token=xy&X-Amz-Signature=s": "https://x.com/a?q=1&access_token=<redacted 2 bytes>" +
			"&X-Amz-Signature=<redacted 1 bytes>",
		"https://x.com/?%61uth=zz&flag": "https://x.com/?%61uth=<redacted 2 bytes>&flag",
	} {
		if got := redactURL(in); got != want {
			t.Errorf("%s:\n got  %s\n want %s", in, got, want)
		}
	}
}

func captured(limit int, data []byte) *capture {
	c := &capture{limit: limit}
	for len(data) > 0 {
		n := min(7, len(data))
		c.add(data[:n])
		data = data[n:]
	}
	return c
}

func gzipped(s string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	io.WriteString(zw, s)
	zw.Close()
	return b.Bytes()
}

func TestCaptureBody(t *testing.T) {
	if b := captured(10, nil).body(""); b != nil {
		t.Errorf("empty body: %+v", b)
	}
	b := captured(100, []byte(`{"model":"x"}`)).body("")
	if b.Size != 13 || b.Text != `{"model":"x"}` || b.Truncated || b.Base64 != "" {
		t.Errorf("text: %+v", b)
	}
	b = captured(5, []byte("abcdé")).body("")
	if b.Size != 6 || b.Text != "abcd" || !b.Truncated {
		t.Errorf("truncated mid-rune: %+v", b)
	}
	bin := []byte{0xff, 0x00, 0xfe, 0x01}
	b = captured(100, bin).body("")
	if b.Base64 != base64.StdEncoding.EncodeToString(bin) || b.Text != "" {
		t.Errorf("binary: %+v", b)
	}
	z := gzipped(strings.Repeat("hello ", 10))
	b = captured(1000, z).body("gzip")
	if b.Size != int64(len(z)) || b.Text != strings.Repeat("hello ", 10) || b.Encoding != "" || b.Truncated {
		t.Errorf("gzip: %+v", b)
	}
	var long strings.Builder
	for i := 0; long.Len() < 50000; i++ {
		fmt.Fprintf(&long, "line %d %x\n", i, i*7919)
	}
	b = captured(4000, gzipped(long.String())).body("gzip")
	if !b.Truncated || len(b.Text) == 0 || !strings.HasPrefix(long.String(), b.Text) {
		t.Errorf("truncated gzip: %+v", b)
	}
	b = captured(1000, []byte("not really brotli")).body("br")
	if b.Encoding != "br" || b.Base64 == "" || b.Text != "" {
		t.Errorf("br: %+v", b)
	}
	b = captured(1000, []byte("broken")).body("gzip")
	if b.Encoding != "gzip" || b.Base64 == "" {
		t.Errorf("bad gzip: %+v", b)
	}
	b = captured(0, []byte("secret body")).body("")
	if b.Size != 11 || b.Text != "" || b.Base64 != "" || b.Truncated {
		t.Errorf("headers only: %+v", b)
	}
}

func TestNetLogSummary(t *testing.T) {
	l := &NetLog{Out: jsonlog.NewWriter(io.Discard)}
	if s := l.Summary(2); len(s) != 0 || l.Failures(2) != "" {
		t.Errorf("empty: %q %q", s, l.Failures(2))
	}
	for _, target := range []string{"a.com:443", "a.com:443", "b.com:443", "c.com:8443", "b.com:443", "a.com:443"} {
		l.write(netRecord{Event: "request", Target: target})
	}
	l.write(netRecord{Event: "tls_error", Target: "pin.com:443", Error: "remote error: tls: bad certificate"})
	l.write(netRecord{Event: "connect", Target: "a.com:443"})
	l.write(netRecord{Event: "tunnel", Target: "pin.com:443"})
	s := l.Summary(2)
	want := []string{
		"sbrt: 6 requests to 3 hosts: a.com (3), b.com (2), …",
		"sbrt: 1 passthrough tunnel to 1 host: pin.com (1)",
	}
	if fmt.Sprint(s) != fmt.Sprint(want) {
		t.Errorf("got  %q\nwant %q", s, want)
	}
	if f := l.Failures(2); f != "sbrt: TLS interception failed for 1 host: pin.com (remote error: tls: bad certificate); "+
		"clients that pin certificates or ignore SSL_CERT_FILE need passthrough" {
		t.Errorf("failures: %q", f)
	}
}
