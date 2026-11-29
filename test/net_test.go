//go:build linux

package test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

func TestSandboxNetworkDecisions(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello via "+r.Host)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	curl := func(url string, extra ...string) string {
		return "curl -sS --noproxy '' -w ' [%{http_code}]' " + strings.Join(extra, " ") + " " + url + " 2>&1"
	}
	cases := []struct {
		name  string
		flags []string
		cmd   string
		want  []string
	}{
		{"exact host and port", []string{"-a", "localhost:" + port, "-a", "127.0.0.1"},
			curl("http://localhost:" + port + "/"), []string{"hello via localhost:" + port, "[200]"}},
		{"tunnel to an allowed name", []string{"-a", "localhost:" + port, "-a", "127.0.0.1"},
			curl("http://localhost:"+port+"/", "-p"), []string{"hello via localhost:" + port, "[200]"}},
		{"label wildcard", []string{"-a", "local*", "-a", "127.0.0.0/8"},
			curl("http://localhost:" + port + "/"), []string{"hello via", "[200]"}},
		{"star", []string{"-a", "*", "-a", "127.0.0.1"},
			curl("http://localhost:" + port + "/"), []string{"hello via", "[200]"}},
		{"wildcard allow, exact deny", []string{"-a", "local*", "-a", "127.0.0.0/8", "-x", "localhost"},
			curl("http://localhost:" + port + "/"), []string{"blocked localhost:" + port, "denied by localhost (flag -x)", "[403]"}},
		{"wildcard allow, port deny", []string{"-a", "local*", "-a", "127.0.0.0/8", "-x", "localhost:" + port},
			curl("http://localhost:" + port + "/"), []string{"denied by localhost:" + port, "[403]"}},
		{"unlisted host", []string{"-a", "localhost:" + port, "-a", "127.0.0.1"},
			curl("http://unlisted.invalid/"), []string{"blocked unlisted.invalid:80 (not in allow list)", "[403]"}},
		{"right name, wrong port", []string{"-a", "localhost:" + port, "-a", "127.0.0.1"},
			curl("http://localhost:1/"), []string{"blocked localhost:1 (not in allow list)", "[403]"}},
		{"loopback needs an IP allow", []string{"-a", "localhost:" + port},
			curl("http://localhost:" + port + "/"), []string{"resolves to private address 127.0.0.1", "[403]"}},
		{"allowed name that doesn't resolve", []string{"-a", "nonexistent.invalid"},
			curl("http://nonexistent.invalid/"), []string{"lookup failed", "[403]"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, _ := se.sh(t, c.cmd, c.flags...)
			for _, want := range c.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in:\n%s", want, out)
				}
			}
			blocked := strings.Contains(out, "[403]")
			if blocked != strings.Contains(out, "sbrt: blocked 1 host:") {
				t.Errorf("the blocked-hosts summary should appear exactly when something was blocked:\n%s", out)
			}
		})
	}
}
