package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/config"
)

func TestNameConstraint(t *testing.T) {
	for _, c := range []struct{ pat, domain, prefix string }{
		{"api.anthropic.com:443", "api.anthropic.com", ""},
		{"*.github.com", "github.com", ""},
		{"api-*.x.com", "x.com", ""},
		{"foo.*.com", "com", ""},
		{"x*", "", ""},
		{"*", "", ""},
		{"10.0.0.1", "", "10.0.0.1/32"},
		{"10.1.0.0/16:5432", "", "10.1.0.0/16"},
		{"[::1]:443", "", "::1/128"},
	} {
		hp, err := ParseHostPattern(c.pat)
		if err != nil {
			t.Fatal(err)
		}
		domain, pfx := hp.NameConstraint()
		got := ""
		if pfx.IsValid() {
			got = pfx.String()
		}
		if domain != c.domain || got != c.prefix {
			t.Errorf("%s: got %q %q, want %q %q", c.pat, domain, got, c.domain, c.prefix)
		}
	}
}

func TestTrustDests(t *testing.T) {
	etc := filepath.Join(t.TempDir(), "etc")
	write := func(rel string) {
		path := filepath.Join(etc, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("roots"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(rel, target string) {
		path := filepath.Join(etc, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	write("ssl/certs/ca-certificates.crt")
	link("ssl/cert.pem", "certs/ca-certificates.crt")
	write("pki/ca-trust/extracted/pem/tls-ca-bundle.pem")
	link("pki/tls/certs/ca-bundle.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem")
	link("pki/tls/cacert.pem", "/nowhere/cacert.pem")

	p := &Policy{Rules: []Rule{{Path: "/etc", Source: etc, Access: Read, Dir: true}}}
	want := []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"}
	if got := p.trustDests(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}

	p.Rules = append(p.Rules, Rule{Path: "/etc/pki", Source: filepath.Join(etc, "pki"), Access: Deny, Dir: true})
	if got := p.trustDests(); !reflect.DeepEqual(got, want[:1]) {
		t.Errorf("with /etc/pki denied: got %q", got)
	}
	if got := (&Policy{}).trustDests(); len(got) != 0 {
		t.Errorf("nothing granted: got %q", got)
	}
}

func TestResolveInspect(t *testing.T) {
	tr := newTree(t)
	resolve := func(env []string, allow ...string) (*Policy, error) {
		cfg := &config.Config{Write: entries(tr.proj), Env: entries(env...), Allow: entries(allow...)}
		return Resolve(Input{Config: cfg, Home: tr.home, Cwd: tr.proj,
			Environ: []string{"SSL_CERT_FILE=/x", "SSL_CERT_DIR=/d"}, Inspect: true})
	}

	p, err := resolve([]string{"SSL_*"}, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Inspect || strings.Contains(strings.Join(p.Env, " "), "SSL_CERT_FILE") ||
		!strings.Contains(strings.Join(p.Env, " "), "SSL_CERT_DIR=/d") {
		t.Errorf("inspect %v, env %q", p.Inspect, p.Env)
	}
	for _, name := range []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS=/x"} {
		if _, err := resolve([]string{name}, "example.com:443"); err == nil || !strings.Contains(err.Error(), "set by sbrt") {
			t.Errorf("%s: got %v", name, err)
		}
	}

	p, err = resolve([]string{"SSL_CERT_FILE"})
	if err != nil || p.Inspect {
		t.Errorf("no allow entries means no proxy to inspect: inspect %v, %v", p.Inspect, err)
	}
}
