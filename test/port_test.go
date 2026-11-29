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

func TestSandboxPortRestricted(t *testing.T) {
	se := newSandboxEnv(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "reached the server")
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	curl := func(url string, extra ...string) string {
		return "curl -sS --noproxy '' -w ' [%{http_code}]' " + strings.Join(extra, " ") + " '" + url + "' 2>&1"
	}
	only443 := []string{"-v", "-a", "localhost:443", "-a", "127.0.0.1:443", "-a", "[::1]:443"}
	cases := []struct {
		name    string
		flags   []string
		cmd     string
		want    []string
		blocked string
	}{
		{"plain http on 443 is allowed", only443, curl("http://localhost:443/"),
			[]string{"allow localhost:443"}, ""},
		{"connect to 443 is allowed", only443, curl("https://localhost/"),
			[]string{"allow localhost:443"}, ""},
		{"ipv4 literal on 443 is allowed", only443, curl("http://127.0.0.1:443/"),
			[]string{"allow 127.0.0.1:443"}, ""},
		{"ipv6 literal on 443 is allowed", only443, curl("http://[::1]:443/"),
			[]string{"allow [::1]:443"}, ""},
		{"plain http to a listening port", only443, curl("http://localhost:" + port + "/"),
			[]string{"blocked localhost:" + port + " (not in allow list)", "[403]"}, "localhost:" + port},
		{"connect to a listening port", only443, curl("http://localhost:"+port+"/", "-p"),
			[]string{"CONNECT tunnel failed, response 403"}, "localhost:" + port},
		{"default http port", only443, curl("http://localhost/"),
			[]string{"blocked localhost:80 (not in allow list)", "[403]"}, "localhost:80"},
		{"connect to 8443", only443, curl("https://localhost:8443/"),
			[]string{"CONNECT tunnel failed, response 403"}, "localhost:8443"},
		{"ipv4 literal on a listening port", only443, curl("http://127.0.0.1:" + port + "/"),
			[]string{"blocked 127.0.0.1:" + port + " (not in allow list)", "[403]"}, "127.0.0.1:" + port},
		{"Host header can't pick the port", only443, curl("http://localhost:"+port+"/", "-H", "'Host: localhost:443'"),
			[]string{"blocked localhost:" + port, "[403]"}, "localhost:" + port},
		{"connect target can't be overridden by Host", only443,
			curl("http://localhost:"+port+"/", "-p", "--proxy-header", "'Host: localhost:443'"),
			[]string{"CONNECT tunnel failed, response 403"}, "localhost:" + port},
		{"ip allow on 443 unlocks loopback only on 443", []string{"-v", "-a", "localhost", "-a", "127.0.0.1:443"},
			curl("http://localhost:" + port + "/"),
			[]string{"resolves to private address 127.0.0.1", "[403]"}, "localhost:" + port},
		{"ip allow on 443 still unlocks 443", []string{"-v", "-a", "localhost", "-a", "127.0.0.1:443"},
			curl("http://localhost:443/"), []string{"allow localhost:443"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, _ := se.sh(t, c.cmd, c.flags...)
			for _, want := range c.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in:\n%s", want, out)
				}
			}
			if strings.Contains(out, "reached the server") {
				t.Errorf("the request reached the server on port %s:\n%s", port, out)
			}
			if c.blocked == "" {
				if strings.Contains(out, "sbrt: blocked") || strings.Contains(out, "[403]") || strings.Contains(out, "response 403") {
					t.Errorf("nothing should be blocked:\n%s", out)
				}
			} else if !strings.Contains(out, "sbrt: blocked 1 host: "+c.blocked) {
				t.Errorf("summary should name %s:\n%s", c.blocked, out)
			}
		})
	}
}
