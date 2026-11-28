package filelog

import (
	"strings"
	"testing"
	"time"

	"github.com/leftmike/sbrt/policy"
)

func TestConsume(t *testing.T) {
	p := &policy.Policy{
		Rules: []policy.Rule{
			{Path: "/home/u", Access: policy.Read},
			{Path: "/home/u/.ssh", Access: policy.Deny},
			{Path: "/home/u/proj", Access: policy.Write},
		},
	}
	in := strings.Join([]string{
		`{"pid":2,"syscall":"openat","path":"/home/u/proj/a.go"}`,
		`{"pid":2,"syscall":"newfstatat","path":"/home/u/.ssh/id"}`,
		`{"pid":3,"syscall":"openat","path":"/etc/shadow"}`,
		`{"pid":3,"syscall":"openat","path":"/etc/shadow"}`,
		`{"pid":3,"syscall":"execve","path":"/proc/self/exe"}`,
		`{"pid":4,"syscall":"openat","path":"/home/u/a b"}`,
		`not json`,
		`{"pid":5,"syscall":"openat","path":"/never"}`,
	}, "\n")
	var out strings.Builder
	l := &Logger{Policy: p, Out: &out, Now: func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC) }}
	l.Consume(strings.NewReader(in))

	want := strings.Join([]string{
		"2026-01-02T03:04:05.006 2 openat write /home/u/proj/a.go",
		"2026-01-02T03:04:05.006 2 newfstatat deny /home/u/.ssh/id",
		"2026-01-02T03:04:05.006 3 openat outside /etc/shadow",
		"2026-01-02T03:04:05.006 3 openat outside /etc/shadow",
		"2026-01-02T03:04:05.006 3 execve sandbox /proc/self/exe",
		"2026-01-02T03:04:05.006 4 openat read /home/u/a b",
		"",
	}, "\n")
	if out.String() != want {
		t.Errorf("log:\n%s\nwant:\n%s", out.String(), want)
	}

	missed := l.Missed()
	if len(missed) != 2 || missed[0] != "/etc/shadow" || missed[1] != "/home/u/.ssh/id" {
		t.Errorf("missed: %v", missed)
	}
}

func TestSummary(t *testing.T) {
	if s := Summary(nil, "/h", 5); s != "" {
		t.Errorf("empty: %q", s)
	}
	if s := Summary([]string{"/h/.aws/credentials"}, "/h", 5); s != "sbrt: 1 path outside your grants: ~/.aws/credentials" {
		t.Errorf("one: %q", s)
	}
	s := Summary([]string{"/etc/shadow", "/h", "/h/x", "/hx"}, "/h", 3)
	if s != "sbrt: 4 paths outside your grants: /etc/shadow, ~, ~/x, …" {
		t.Errorf("limit: %q", s)
	}
}
