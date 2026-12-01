//go:build linux

package test

import (
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxLogNet(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secure hello "+r.URL.Path)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	roots := filepath.Join(se.home, "outside", "roots.pem")
	se.write(t, roots, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	se.env = append(se.env, "SSL_CERT_FILE="+roots)

	url := "https://127.0.0.1:" + port
	script := `export NO_PROXY= no_proxy=
curl -sS ` + url + `/env; echo
curl -sS --cacert /etc/ssl/certs/ca-certificates.crt ` + url + `/system; echo
curl -sSv ` + url + `/issuer 2>&1 | grep -i 'issuer:'
curl -sS -H 'Authorization: Bearer topsecret' -d '{"prompt":"hi"}' '` + url + `/post?token=alsosecret'; echo
echo "run: $(ls /run/sbrt | tr '\n' ' ')"`
	if _, err := exec.LookPath("node"); err == nil {
		script += `
node -e "require('https').get('` + url + `/node', r => { r.resume(); console.log('node', r.statusCode) }).on('error', e => console.log('node error', e.message))"`
	}
	logPath := filepath.Join(se.proj, "net.log")
	out, code := se.sh(t, script, "-a", "127.0.0.1", "-v", "--trace-file", logPath)
	requests := 4
	if strings.Contains(script, "node -e") {
		requests++
	}
	summary := fmt.Sprintf("sbrt: %d requests to 1 host: 127.0.0.1:%s (%d)", requests, port, requests)
	for _, want := range []string{"secure hello /env", "secure hello /system", "sbrt per-run CA", "ca.pem", summary} {
		if !strings.Contains(out, want) {
			t.Errorf("exit %d, missing %q in:\n%s", code, want, out)
		}
	}
	if strings.Contains(lastLine(out, "run: "), "key") {
		t.Errorf("something key-like in /run/sbrt:\n%s", out)
	}

	fi, err := os.Stat(logPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("net.log: %v %v", fi, err)
	}
	b, _ := os.ReadFile(logPath)
	var netLines []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, `"type":"net"`) {
			netLines = append(netLines, l)
		}
	}
	log := strings.Join(netLines, "\n")
	if strings.Contains(log, "topsecret") || strings.Contains(log, "alsosecret") {
		t.Errorf("a secret reached net.log:\n%s", log)
	}
	for _, want := range []string{`"Authorization":["\u003credacted 16 bytes\u003e"]`, `"text":"{\"prompt\":\"hi\"}"`,
		`"text":"secure hello /post"`, `"event":"connect"`, `"tls":"TLS 1.3"`} {
		if !strings.Contains(log, want) {
			t.Errorf("missing %s in net.log:\n%s", want, log)
		}
	}
	paths := []string{"/env", "/system", "/issuer"}
	if strings.Contains(out, "node 200") {
		paths = append(paths, "/node")
	} else if strings.Contains(script, "node -e") {
		t.Errorf("node failed:\n%s", out)
	}
	for _, path := range paths {
		if !strings.Contains(log, `"url":"`+url+path+`","status":200`) {
			t.Errorf("no 200 for %s in net.log:\n%s", path, log)
		}
	}
}

func TestSandboxLogNetPassthrough(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "direct hello")
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	roots := filepath.Join(se.home, "outside", "roots.pem")
	se.write(t, roots, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	se.env = append(se.env, "SSL_CERT_FILE="+roots)

	logPath := filepath.Join(se.proj, "net.log")
	out, code := se.sh(t, "export NO_PROXY= no_proxy=\ncurl -sSv https://127.0.0.1:"+port+"/ 2>&1 | grep -iE 'issuer:|direct hello'",
		"-a", "127.0.0.1", "--passthrough-net", "127.0.0.1:"+port, "-v", "--trace-file", logPath)
	if !strings.Contains(out, "direct hello") || strings.Contains(out, "sbrt per-run CA") ||
		!strings.Contains(out, "sbrt: 1 passthrough tunnel to 1 host: 127.0.0.1:"+port) {
		t.Errorf("exit %d:\n%s", code, out)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), `"event":"tunnel"`) || strings.Contains(string(b), `"event":"request"`) {
		t.Errorf("net.log:\n%s", b)
	}
}
