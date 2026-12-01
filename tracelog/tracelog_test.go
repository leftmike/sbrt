package tracelog

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/leftmike/sbrt/policy"
)

var fixed = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC) }

func TestFileLog(t *testing.T) {
	p := &policy.Policy{
		Rules: []policy.Rule{
			{Path: "/home/u", Access: policy.Read},
			{Path: "/home/u/.ssh", Access: policy.Deny},
			{Path: "/home/u/proj", Access: policy.Write},
		},
	}
	in := strings.Join([]string{
		`{"kind":"file","pid":2,"syscall":"openat","path":"/home/u/proj/a.go"}`,
		`{"kind":"file","pid":2,"syscall":"newfstatat","path":"/home/u/.ssh/id"}`,
		`{"kind":"file","pid":3,"syscall":"openat","path":"/etc/shadow"}`,
		`{"kind":"file","pid":3,"syscall":"openat","path":"/etc/shadow"}`,
		`{"kind":"proc","pid":3,"event":"exec","path":"/usr/bin/cat"}`,
		`{"kind":"file","pid":3,"syscall":"execve","path":"/proc/self/exe"}`,
		`{"kind":"file","pid":4,"syscall":"openat","path":"/home/u/a b"}`,
		`not json`,
		`{"kind":"file","pid":5,"syscall":"openat","path":"/never"}`,
	}, "\n")
	var out strings.Builder
	fl := &FileLog{Policy: p, Out: &out}
	Consume(strings.NewReader(in), fl, nil, fixed)

	want := strings.Join([]string{
		`{%[1]s,"type":"file","pid":2,"syscall":"openat","class":"write","path":"/home/u/proj/a.go"}`,
		`{%[1]s,"type":"file","pid":2,"syscall":"newfstatat","class":"deny","path":"/home/u/.ssh/id"}`,
		`{%[1]s,"type":"file","pid":3,"syscall":"openat","class":"outside","path":"/etc/shadow"}`,
		`{%[1]s,"type":"file","pid":3,"syscall":"openat","class":"outside","path":"/etc/shadow"}`,
		`{%[1]s,"type":"file","pid":3,"syscall":"execve","class":"sandbox","path":"/proc/self/exe"}`,
		`{%[1]s,"type":"file","pid":4,"syscall":"openat","class":"read","path":"/home/u/a b"}`,
		"",
	}, "\n")
	want = fmt.Sprintf(want, `"time":"2026-01-02T03:04:05.006Z"`)
	if out.String() != want {
		t.Errorf("log:\n%s\nwant:\n%s", out.String(), want)
	}
	missed := fl.Missed()
	if len(missed) != 2 || missed[0] != "/etc/shadow" || missed[1] != "/home/u/.ssh/id" {
		t.Errorf("missed: %v", missed)
	}
}

func TestProcLog(t *testing.T) {
	in := strings.Join([]string{
		`{"kind":"proc","pid":9,"ppid":1,"syscall":"execve","event":"exec","path":"/usr/bin/sh","argv":["sh","-c","ls; true"],"cwd":"/p"}`,
		`{"kind":"proc","pid":9,"ppid":1,"syscall":"clone","event":"fork","flags":17}`,
		`{"kind":"proc","pid":10,"ppid":9,"syscall":"execve","event":"exec","path":"/usr/bin/ls","argv":["ls"],"cwd":"/p","truncated":true}`,
		`{"kind":"proc","pid":11,"ppid":9,"syscall":"execve","event":"exec","path":"/usr/bin/ls","cwd":"/p"}`,
		`{"kind":"proc","pid":9,"ppid":1,"syscall":"kill","event":"signal","signal":15,"target":10}`,
		`{"kind":"proc","pid":10,"ppid":9,"event":"exit","status":"signal=15"}`,
		`{"kind":"file","pid":9,"syscall":"openat","path":"/x"}`,
		`{"kind":"proc","pid":9,"ppid":1,"event":"exit","status":"status=0"}`,
	}, "\n")
	var out strings.Builder
	pl := &ProcLog{Out: &out}
	Consume(strings.NewReader(in), nil, pl, fixed)

	want := strings.Join([]string{
		`{%[1]s,"type":"proc","pid":9,"ppid":1,"event":"exec","syscall":"execve","path":"/usr/bin/sh","argv":["sh","-c","ls; true"],"cwd":"/p"}`,
		`{%[1]s,"type":"proc","pid":9,"ppid":1,"event":"fork","syscall":"clone","flags":17}`,
		`{%[1]s,"type":"proc","pid":10,"ppid":9,"event":"exec","syscall":"execve","path":"/usr/bin/ls","argv":["ls"],"truncated":true,"cwd":"/p"}`,
		`{%[1]s,"type":"proc","pid":11,"ppid":9,"event":"exec","syscall":"execve","path":"/usr/bin/ls","cwd":"/p"}`,
		`{%[1]s,"type":"proc","pid":9,"ppid":1,"event":"signal","syscall":"kill","signal":15,"target":10}`,
		`{%[1]s,"type":"proc","pid":10,"ppid":9,"event":"exit","status":"signal=15"}`,
		`{%[1]s,"type":"proc","pid":9,"ppid":1,"event":"exit","status":"status=0"}`,
		``,
	}, "\n")
	want = fmt.Sprintf(want, `"time":"2026-01-02T03:04:05.006Z"`)
	if out.String() != want {
		t.Errorf("log:\n%s\nwant:\n%s", out.String(), want)
	}
	if s := pl.Summary(5); s != "sbrt: ran 3 processes: ls ×2, sh ×1" {
		t.Errorf("summary: %q", s)
	}
	if s := (&ProcLog{}).Summary(5); s != "" {
		t.Errorf("empty summary: %q", s)
	}
}

func TestFilesSummary(t *testing.T) {
	if s := FilesSummary(nil, "/h", 5); s != "" {
		t.Errorf("empty: %q", s)
	}
	if s := FilesSummary([]string{"/h/.aws/credentials"}, "/h", 5); s != "sbrt: 1 path outside your grants: ~/.aws/credentials" {
		t.Errorf("one: %q", s)
	}
	s := FilesSummary([]string{"/etc/shadow", "/h", "/h/x", "/hx"}, "/h", 3)
	if s != "sbrt: 4 paths outside your grants: /etc/shadow, ~, ~/x, …" {
		t.Errorf("limit: %q", s)
	}
}

func TestSharedTrace(t *testing.T) {
	p := &policy.Policy{Rules: []policy.Rule{{Path: "/p", Access: policy.Write}}}
	in := strings.Join([]string{
		`{"kind":"proc","pid":2,"ppid":1,"syscall":"execve","event":"exec","path":"/bin/x\nforged"}`,
		`{"kind":"file","pid":2,"syscall":"openat","path":"/p/a"}`,
	}, "\n")
	var out strings.Builder
	w := &LockedWriter{W: &out}
	code := 3
	WriteRun(w, RunRecord{Time: fixed(), Event: "start", Argv: []string{"sbrt", "x"}})
	Consume(strings.NewReader(in), &FileLog{Policy: p, Out: w}, &ProcLog{Out: w}, fixed)
	WriteRun(w, RunRecord{Time: fixed(), Event: "end", ExitCode: &code})

	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	var types []string
	for _, l := range lines {
		var r struct{ Type, Event string }
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		types = append(types, r.Type+"/"+r.Event)
	}
	if got := strings.Join(types, " "); got != "run/start proc/exec file/ run/end" {
		t.Errorf("records: %s\n%s", got, out.String())
	}
	if !strings.Contains(lines[3], `"exit_code":3`) {
		t.Errorf("end: %s", lines[3])
	}
}
