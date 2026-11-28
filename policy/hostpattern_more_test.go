package policy

import (
	"net/netip"
	"testing"
)

func TestHostPatternMoreMatches(t *testing.T) {
	none := netip.Addr{}
	ip := netip.MustParseAddr
	cases := []struct {
		pat  string
		host string
		addr netip.Addr
		port int
		want bool
	}{
		{"*.*.example.com", "a.b.example.com", none, 1, true},
		{"*.*.example.com", "x.y.b.example.com", none, 1, true},
		{"*.*.example.com", "b.example.com", none, 1, false},
		{"a.*.c", "a.b.c", none, 1, true},
		{"a.*.c", "a.b.b.c", none, 1, false},
		{"a.*.c", "a..c", none, 1, false},
		{"**.example.com", "a.example.com", none, 1, true},
		{"**.example.com", "a.b.example.com", none, 1, false},
		{"Example.COM", "example.com", none, 1, true},
		{"example.com.", "example.com", none, 1, true},
		{"_dmarc.example.com", "_DMARC.example.com", none, 1, true},
		{"*:*", "anything", none, 65535, true},
		{"*.", "a.b.example.com", none, 1, true},
		{"*.", "localhost", none, 1, true},
		{"*.:443", "a.b", none, 80, false},
		{"*", "a..b", none, 1, true},
		{"*.example.com", "a..example.com", none, 1, false},
		{"*.example.com", ".example.com", none, 1, false},
		{"example.com", "example.com..", none, 1, false},
		{"example.com:1", "example.com", none, 1, true},
		{"example.com:65535", "example.com", none, 65535, true},
		{"example.com:0443", "example.com", none, 443, true},
		{"[::1]", "x", ip("::1"), 9, true},
		{"[::1]:*", "x", ip("::1"), 9, true},
		{"::ffff:10.0.0.1", "x", ip("10.0.0.1"), 9, true},
		{"10.1.2.3/8", "x", ip("10.200.0.1"), 9, true},
		{"10.0.0.0/8:5432", "db", ip("10.1.1.1"), 5432, true},
		{"10.0.0.0/8:5432", "db", ip("10.1.1.1"), 5433, false},
		{"2001:db8::1:443", "x", ip("2001:db8::1:443"), 80, true},
		{"2001:db8::1:443", "x", ip("2001:db8::1"), 443, false},
	}
	for _, c := range cases {
		p := mustPattern(t, c.pat)
		if got := p.Match(c.host, c.addr, c.port); got != c.want {
			t.Errorf("%q.Match(%q, %v, %d) = %v, want %v", c.pat, c.host, c.addr, c.port, got, c.want)
		}
	}
}

func TestHostPatternMoreErrors(t *testing.T) {
	for _, s := range []string{
		"bücher.de", "example.com:", "fe80::1%eth0", "[fe80::1%eth0]:80", "[2001:db8::/32]:443",
		"example.com:-1", "a/b.com", "example.com:1:2",
	} {
		if p, err := ParseHostPattern(s); err == nil {
			t.Errorf("%q: expected error, got %+v", s, p)
		}
	}
}

func TestAllowedDenyWinsMore(t *testing.T) {
	none := netip.Addr{}
	allow := []HostPattern{mustPattern(t, "api.github.com:443"), mustPattern(t, "github.com")}
	deny := []HostPattern{mustPattern(t, "*.github.com"), mustPattern(t, "github.com:22")}

	if ok, by := Allowed(allow, deny, "api.github.com", none, 443); ok || by == nil || by.Raw != "*.github.com" {
		t.Errorf("an exact allow still loses to a wildcard deny: %v %+v", ok, by)
	}
	if ok, by := Allowed(allow, deny, "github.com", none, 443); !ok || by == nil || by.Raw != "github.com" {
		t.Errorf("github.com:443: %v %+v", ok, by)
	}
	if ok, by := Allowed(allow, deny, "github.com", none, 22); ok || by == nil || by.Raw != "github.com:22" {
		t.Errorf("a deny with a port blocks only that port: %v %+v", ok, by)
	}
	if ok, by := Allowed(nil, deny, "example.com", none, 443); ok || by != nil {
		t.Errorf("no allow list: %v %+v", ok, by)
	}
	if ok, by := Allowed(allow, nil, "example.com", none, 443); ok || by != nil {
		t.Errorf("unlisted: %v %+v", ok, by)
	}
}
