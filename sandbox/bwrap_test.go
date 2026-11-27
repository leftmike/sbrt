package sandbox

import (
	"flag"
	"os"
	"path/filepath"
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
	args := BwrapArgs(p)
	golden(t, "bwrap.golden", FormatCommand("bwrap", args)+"\n")

	if args[len(args)-4] != "--" {
		t.Errorf("command must follow --: %v", args[len(args)-6:])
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
