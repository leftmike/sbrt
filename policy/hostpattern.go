package policy

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const AnyPort = 0

type HostPattern struct {
	Raw    string
	Origin string
	Port   int

	anyHost  bool
	multi    bool
	labels   []string
	addr     netip.Addr
	prefix   netip.Prefix
	isAddr   bool
	isPrefix bool
}

func (p HostPattern) String() string { return p.Raw }

func (p HostPattern) IsIP() bool { return p.isAddr || p.isPrefix }

func ParseHostPattern(s string) (HostPattern, error) {
	p := HostPattern{Raw: s}
	host, port, err := splitHostPort(s)
	if err != nil {
		return p, err
	}
	p.Port = port

	if host == "" {
		return p, fmt.Errorf("%q: empty host", s)
	}
	if host == "*" || host == "*." {
		p.anyHost = true
		return p, nil
	}
	if strings.Contains(host, "/") {
		pfx, err := netip.ParsePrefix(host)
		if err != nil {
			return p, fmt.Errorf("%q: invalid CIDR", s)
		}
		p.prefix = pfx.Masked()
		p.isPrefix = true
		return p, nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return p, fmt.Errorf("%q: zoned addresses are not supported", s)
		}
		p.addr = a.Unmap()
		p.isAddr = true
		return p, nil
	}
	if strings.Contains(host, "*") {
		if _, err := netip.ParseAddr(strings.ReplaceAll(host, "*", "0")); err == nil {
			return p, fmt.Errorf("%q: wildcards are not allowed in IP addresses; use a CIDR", s)
		}
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	labels := strings.Split(host, ".")
	for i, l := range labels {
		if l == "" {
			return p, fmt.Errorf("%q: empty label", s)
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '*') {
				return p, fmt.Errorf("%q: invalid character %q in host", s, c)
			}
		}
		if i == 0 && l == "*" && len(labels) > 1 {
			p.multi = true
		}
	}
	if p.multi {
		labels = labels[1:]
	}
	p.labels = labels
	return p, nil
}

func splitHostPort(s string) (string, int, error) {
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return "", 0, fmt.Errorf("%q: missing ]", s)
		}
		host, rest := s[1:end], s[end+1:]
		if a, err := netip.ParseAddr(host); err != nil || !a.Is6() {
			return "", 0, fmt.Errorf("%q: brackets are only for IPv6 addresses", s)
		}
		if rest == "" {
			return host, AnyPort, nil
		}
		if !strings.HasPrefix(rest, ":") {
			return "", 0, fmt.Errorf("%q: unexpected text after ]", s)
		}
		port, err := parsePort(s, rest[1:])
		return host, port, err
	}
	switch strings.Count(s, ":") {
	case 0:
		return s, AnyPort, nil
	case 1:
		i := strings.LastIndex(s, ":")
		port, err := parsePort(s, s[i+1:])
		return s[:i], port, err
	default:
		return s, AnyPort, nil
	}
}

func parsePort(s, port string) (int, error) {
	if port == "*" {
		return AnyPort, nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strings.HasPrefix(port, "+") {
		return 0, fmt.Errorf("%q: port must be 1-65535 or *", s)
	}
	return n, nil
}

func (p HostPattern) Match(host string, addr netip.Addr, port int) bool {
	if p.Port != AnyPort && p.Port != port {
		return false
	}
	if p.anyHost {
		return true
	}
	addr = addr.Unmap()
	if p.isAddr {
		return addr.IsValid() && addr == p.addr
	}
	if p.isPrefix {
		return addr.IsValid() && p.prefix.Contains(addr)
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	hl := strings.Split(host, ".")
	for _, l := range hl {
		if l == "" {
			return false
		}
	}
	if p.multi {
		if len(hl) < len(p.labels)+1 {
			return false
		}
		hl = hl[len(hl)-len(p.labels):]
	} else if len(hl) != len(p.labels) {
		return false
	}
	for i, l := range p.labels {
		if !globLabel(l, hl[i]) {
			return false
		}
	}
	return true
}

func globLabel(pat, s string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return len(s) >= len(last) && strings.HasSuffix(s, last)
}

func Allowed(allow, deny []HostPattern, host string, addr netip.Addr, port int) (bool, *HostPattern) {
	for i := range deny {
		if deny[i].Match(host, addr, port) {
			return false, &deny[i]
		}
	}
	for i := range allow {
		if allow[i].Match(host, addr, port) {
			return true, &allow[i]
		}
	}
	return false, nil
}

// NameConstraint returns the narrowest X.509 name constraint covering the
// pattern: a DNS domain, an IP prefix, or neither when only "any host" will do.
func (p HostPattern) NameConstraint() (string, netip.Prefix) {
	switch {
	case p.isPrefix:
		return "", p.prefix
	case p.isAddr:
		return "", netip.PrefixFrom(p.addr, p.addr.BitLen())
	case p.anyHost:
		return "", netip.Prefix{}
	}
	i := len(p.labels)
	for i > 0 && !strings.Contains(p.labels[i-1], "*") {
		i--
	}
	return strings.Join(p.labels[i:], "."), netip.Prefix{}
}
