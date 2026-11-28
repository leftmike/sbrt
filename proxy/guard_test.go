package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

type scriptedDNS struct {
	mu      sync.Mutex
	answers [][]string
	calls   int
}

func (s *scriptedDNS) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.calls
	if i >= len(s.answers) {
		i = len(s.answers) - 1
	}
	s.calls++
	var addrs []netip.Addr
	for _, a := range s.answers[i] {
		addrs = append(addrs, netip.MustParseAddr(a))
	}
	return addrs, nil
}

type recordingDialer struct {
	mu     sync.Mutex
	dialed []string
	fail   map[string]bool
}

func (d *recordingDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	fail := d.fail[addr]
	d.mu.Unlock()
	if fail {
		return nil, errors.New("connection refused")
	}
	c, other := net.Pipe()
	other.Close()
	return c, nil
}

func TestRebindingDialsTheCheckedAddress(t *testing.T) {
	dns := &scriptedDNS{answers: [][]string{{"93.184.216.34"}, {"127.0.0.1"}}}
	d := &recordingDialer{}
	p := &Proxy{Allow: patterns(t, "*.example.com"), Resolver: dns.resolve, Dial: d.dial}

	conn, err := p.connect(context.Background(), "rebind.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if dns.calls != 1 {
		t.Errorf("the name must be looked up once, got %d lookups", dns.calls)
	}
	if len(d.dialed) != 1 || d.dialed[0] != "93.184.216.34:443" {
		t.Errorf("dialed %v, want only the address that was checked", d.dialed)
	}
}

func TestPrivateFirstAnswerIsRefused(t *testing.T) {
	dns := &scriptedDNS{answers: [][]string{{"127.0.0.1"}, {"93.184.216.34"}}}
	d := &recordingDialer{}
	p := &Proxy{Allow: patterns(t, "*.example.com"), Resolver: dns.resolve, Dial: d.dial}

	if _, err := p.connect(context.Background(), "rebind.example.com:443"); err == nil ||
		!strings.Contains(err.Error(), "private address 127.0.0.1") {
		t.Errorf("got %v", err)
	}
	if len(d.dialed) != 0 || dns.calls != 1 {
		t.Errorf("nothing should be dialed or looked up again: dialed %v, lookups %d", d.dialed, dns.calls)
	}
}

func TestRestrictedAnswersAreNeverDialed(t *testing.T) {
	dns := &scriptedDNS{answers: [][]string{{"10.0.0.1", "93.184.216.34", "fd00::1", "2606:4700::1111"}}}
	d := &recordingDialer{fail: map[string]bool{"93.184.216.34:443": true}}
	p := &Proxy{Allow: patterns(t, "*.example.com"), Resolver: dns.resolve, Dial: d.dial}

	conn, err := p.connect(context.Background(), "mixed.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	want := []string{"93.184.216.34:443", "[2606:4700::1111]:443"}
	if strings.Join(d.dialed, " ") != strings.Join(want, " ") {
		t.Errorf("dialed %v, want %v: public addresses in order, private ones never", d.dialed, want)
	}
}

func TestRestrictedAnswersThroughDecide(t *testing.T) {
	for _, addr := range []string{
		"127.0.0.1", "::1", "::ffff:127.0.0.1", "fd00::1", "fe80::1", "169.254.169.254",
		"100.100.100.200", "192.168.1.1", "0.0.0.0", "::", "224.0.0.1", "64:ff9b::7f00:1",
	} {
		dns := &scriptedDNS{answers: [][]string{{addr}}}
		p := &Proxy{Allow: patterns(t, "*"), Resolver: dns.resolve}
		if d := p.Decide(context.Background(), "x.example.com", 443); d.Allowed {
			t.Errorf("x.example.com resolving to %s was allowed", addr)
		}
	}
	dns := &scriptedDNS{answers: [][]string{{"2606:4700::1111"}}}
	p := &Proxy{Allow: patterns(t, "*"), Resolver: dns.resolve}
	if d := p.Decide(context.Background(), "x.example.com", 443); !d.Allowed {
		t.Errorf("a public IPv6 answer should be allowed: %s", d.Reason)
	}
}

func TestUnspecifiedTargets(t *testing.T) {
	p := &Proxy{Allow: patterns(t, "*")}
	for _, host := range []string{"0.0.0.0", "::", "0.1.2.3"} {
		if d := p.Decide(context.Background(), host, 80); d.Allowed {
			t.Errorf("%s reaches the host's own services on Linux; it must be refused", host)
		}
	}
	p = &Proxy{Allow: patterns(t, "0.0.0.0")}
	if d := p.Decide(context.Background(), "0.0.0.0", 80); !d.Allowed {
		t.Errorf("an explicit IP allow unlocks it: %s", d.Reason)
	}
}

func TestCIDRUnlocksOnlyItsRange(t *testing.T) {
	cases := []struct {
		answer string
		ok     bool
		reason string
	}{
		{"10.1.2.3", true, "allowed by *.corp"},
		{"10.2.0.1", false, "private address 10.2.0.1"},
		{"10.1.5.5", false, "denied by 10.1.5.0/24"},
		{"127.0.0.1", false, "private address 127.0.0.1"},
	}
	for _, c := range cases {
		dns := &scriptedDNS{answers: [][]string{{c.answer}}}
		p := &Proxy{
			Allow:    patterns(t, "*.corp", "10.1.0.0/16"),
			Deny:     patterns(t, "10.1.5.0/24"),
			Resolver: dns.resolve,
		}
		d := p.Decide(context.Background(), "db.corp", 5432)
		if d.Allowed != c.ok || !strings.Contains(d.Reason, c.reason) {
			t.Errorf("db.corp -> %s: %v %q, want %v %q", c.answer, d.Allowed, d.Reason, c.ok, c.reason)
		}
	}

	dns := &scriptedDNS{answers: [][]string{{"10.1.2.3"}}}
	p := &Proxy{Allow: patterns(t, "10.1.0.0/16"), Resolver: dns.resolve}
	if d := p.Decide(context.Background(), "db.corp", 5432); d.Allowed || dns.calls != 0 {
		t.Errorf("a CIDR alone doesn't admit a hostname, and the name isn't looked up: %v %q, lookups %d",
			d.Allowed, d.Reason, dns.calls)
	}
}
