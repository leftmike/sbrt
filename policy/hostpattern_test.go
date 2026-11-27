package policy

import (
	"net/netip"
	"testing"
)

func mustPattern(t *testing.T, s string) HostPattern {
	t.Helper()
	p, err := ParseHostPattern(s)
	if err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return p
}

func TestHostPatternMatch(t *testing.T) {
	none := netip.Addr{}
	ip := netip.MustParseAddr
	cases := []struct {
		pat  string
		host string
		addr netip.Addr
		port int
		want bool
	}{
		{"example.com", "example.com", none, 443, true},
		{"example.com", "EXAMPLE.com.", none, 80, true},
		{"example.com", "a.example.com", none, 443, false},
		{"example.com:443", "example.com", none, 443, true},
		{"example.com:443", "example.com", none, 80, false},
		{"example.com:*", "example.com", none, 22, true},
		{"*.example.com", "a.example.com", none, 443, true},
		{"*.example.com", "a.b.example.com", none, 443, true},
		{"*.example.com", "example.com", none, 443, false},
		{"*.example.com", "badexample.com", none, 443, false},
		{"api-*.example.com", "api-eu.example.com", none, 443, true},
		{"api-*.example.com", "api-.example.com", none, 443, true},
		{"api-*.example.com", "api-eu.x.example.com", none, 443, false},
		{"*.s3.*.amazonaws.com", "bucket.s3.us-east-1.amazonaws.com", none, 443, true},
		{"*.s3.*.amazonaws.com", "s3.us-east-1.amazonaws.com", none, 443, false},
		{"*.s3.*.amazonaws.com", "b.s3.a.b.amazonaws.com", none, 443, false},
		{"example.*", "example.com", none, 443, true},
		{"example.*", "example.com.evil.net", none, 443, false},
		{"a*b*c.com", "aXXbYYc.com", none, 1, true},
		{"a*b*c.com", "abc.com", none, 1, true},
		{"a*b*c.com", "acb.com", none, 1, false},
		{"*", "anything.at.all", none, 9, true},
		{"*", "10.0.0.1", ip("10.0.0.1"), 9, true},
		{"*:443", "x.com", none, 80, false},
		{"10.1.2.3", "10.1.2.3", ip("10.1.2.3"), 80, true},
		{"10.1.2.3", "host.lan", ip("10.1.2.3"), 80, true},
		{"10.1.2.3", "10.1.2.4", ip("10.1.2.4"), 80, false},
		{"10.0.0.0/8", "db.internal", ip("10.9.8.7"), 5432, true},
		{"10.0.0.0/8", "db.internal", ip("11.0.0.1"), 5432, false},
		{"10.0.0.0/8", "db.internal", none, 5432, false},
		{"10.0.0.0/8", "x", ip("::ffff:10.1.1.1"), 1, true},
		{"[2001:db8::1]:8080", "x", ip("2001:db8::1"), 8080, true},
		{"[2001:db8::1]:8080", "x", ip("2001:db8::1"), 80, false},
		{"2001:db8::/32", "x", ip("2001:db8:1::5"), 1, true},
		{"2001:db8::1", "x", ip("2001:db8::1"), 1, true},
		{"example.com", "10.0.0.1", ip("10.0.0.1"), 1, false},
	}
	for _, c := range cases {
		p := mustPattern(t, c.pat)
		if got := p.Match(c.host, c.addr, c.port); got != c.want {
			t.Errorf("%q.Match(%q, %v, %d) = %v, want %v", c.pat, c.host, c.addr, c.port, got, c.want)
		}
	}
}

func TestHostPatternErrors(t *testing.T) {
	bad := []string{
		"", ":443", "example..com", ".example.com", "example.com:0", "example.com:65536",
		"example.com:http", "10.0.*.1", "[example.com]:443", "[2001:db8::1", "[2001:db8::1]x",
		"10.0.0.0/33", "exa mple.com", "example.com:+80",
	}
	for _, s := range bad {
		if _, err := ParseHostPattern(s); err == nil {
			t.Errorf("%q: expected error", s)
		}
	}
}

func TestAllowedDenyWins(t *testing.T) {
	allow := []HostPattern{mustPattern(t, "*.github.com"), mustPattern(t, "gist.github.com:443")}
	deny := []HostPattern{mustPattern(t, "gist.github.com")}
	none := netip.Addr{}

	if ok, _ := Allowed(allow, deny, "api.github.com", none, 443); !ok {
		t.Error("api.github.com should be allowed")
	}
	ok, by := Allowed(allow, deny, "gist.github.com", none, 443)
	if ok || by == nil || by.Raw != "gist.github.com" {
		t.Errorf("gist.github.com should be denied by the deny entry, got %v %v", ok, by)
	}
	if ok, by := Allowed(allow, deny, "example.com", none, 443); ok || by != nil {
		t.Error("example.com should not match anything")
	}
	if ok, _ := Allowed(nil, nil, "example.com", none, 443); ok {
		t.Error("empty allow means no network")
	}
}
