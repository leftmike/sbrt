package sandbox

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/policy"
)

var update = flag.Bool("update", false, "update golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create)", err)
	}
	if got != string(want) {
		t.Errorf("%s mismatch:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func TestBwrapArgs(t *testing.T) {
	p := &policy.Policy{
		Rules: []policy.Rule{
			{Path: "/", Source: "/", Access: policy.Read, Dir: true},
			{Path: "/home/u", Source: "/home/u", Access: policy.Read, Dir: true},
			{Path: "/lib", Source: "/usr/lib", Access: policy.Read, Dir: true},
			{Path: "/run", Source: "/run", Access: policy.Deny, Dir: true},
			{Path: "/tmp", Source: "/tmp", Access: policy.Write, Dir: true},
			{Path: "/home/u/.ssh", Source: "/home/u/.ssh", Access: policy.Deny, Dir: true},
			{Path: "/home/u/proj", Source: "/home/u/proj", Access: policy.Write, Dir: true},
			{Path: "/home/u/proj/.env", Source: "/home/u/proj/.env", Access: policy.Deny},
			{Path: "/home/u/.ssh/known_hosts", Source: "/home/u/.ssh/known_hosts", Access: policy.Read},
		},
		Placeholders: []string{"/work/x"},
		Masks: []policy.Rule{
			{Path: "/home/u/.sbrt", Access: policy.Deny, Dir: true},
			{Path: "/home/u/proj/sbrt.hcl", Access: policy.Deny},
		},
		Env:     []string{"HOME=/home/u", "PATH=/usr/bin:/bin", "SECRET=it's"},
		Cwd:     "/work/x",
		Command: []string{"sh", "-c", "echo 'hi'"},
	}
	args, err := BwrapArgs(p, Options{Self: "/opt/sbrt", StatusFD: 3, SeccompFD: 4, ProxySocket: "/home/u/.sbrt/run/42/proxy.sock"})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "bwrap.golden", FormatCommand("bwrap", args)+"\n")

	tail := args[len(args)-9:]
	want := []string{"--", InnerPath, "__inner", "--proxy", "/run/sbrt/proxy.sock", "--", "sh", "-c", "echo 'hi'"}
	for i := range want {
		if tail[i] != want[i] {
			t.Errorf("command must follow __inner --: %v", tail)
			break
		}
	}
	idx := func(s string) int {
		for i, a := range args {
			if a == s {
				return i
			}
		}
		return -1
	}
	if !(idx("/") < idx("/proc") && idx("/proc") < idx("/tmp")) {
		t.Error("/ must be mounted before /proc, and /proc before the user's /tmp")
	}
}

func TestBwrapArgsReservedDir(t *testing.T) {
	p := &policy.Policy{
		Rules: []policy.Rule{{Path: "/", Source: "/", Access: policy.Read, Dir: true, Origin: "f:1"}},
		Cwd:   "/",
	}
	if _, err := BwrapArgs(p, Options{Self: "/opt/sbrt"}); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Errorf("got %v", err)
	}
	p.Rules = append(p.Rules, policy.Rule{Path: "/run", Source: "/run", Access: policy.Deny, Dir: true})
	if _, err := BwrapArgs(p, Options{Self: "/opt/sbrt"}); err != nil {
		t.Errorf("a denied /run is a tmpfs and is fine: %v", err)
	}
}

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"/usr/bin": "/usr/bin",
		"":         "''",
		"a b":      "'a b'",
		"it's":     `'it'\''s'`,
	}
	for in, want := range cases {
		if got := quote(in); got != want {
			t.Errorf("quote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBwrapArgsTrustNeedsInspect(t *testing.T) {
	p := &policy.Policy{Cwd: "/"}
	trust := TrustFiles{Cert: "/r/ca.pem", Bundle: "/r/ca-bundle.pem"}
	for _, opts := range []Options{
		{Self: "/opt/sbrt", ProxySocket: "/r/proxy.sock", Trust: trust},
		{Self: "/opt/sbrt", Trust: trust},
	} {
		p.Inspect = opts.ProxySocket == ""
		if _, err := BwrapArgs(p, opts); err == nil {
			t.Errorf("%+v: expected an error", opts)
		}
	}
}
