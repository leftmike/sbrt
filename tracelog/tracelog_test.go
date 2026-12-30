package tracelog

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/leftmike/sbrt/jsonlog"
	"github.com/leftmike/sbrt/policy"
)

var fixed = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC) }

func render(t *testing.T, out string) string {
	t.Helper()
	events, err := jsonlog.Read(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range events {
		if !e.Time.Equal(fixed()) {
			t.Errorf("time: %v", e.Time)
		}
		keys := make([]string, 0, len(e.Attrs))
		for k := range e.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString(e.Name)
		for _, k := range keys {
			fmt.Fprintf(&b, " %s=%q", k, fmt.Sprint(e.Attrs[k]))
		}
		b.WriteString("\n")
	}
	return b.String()
}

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
	fl := &FileLog{Policy: p, Out: jsonlog.NewWriter(&out)}
	Consume(strings.NewReader(in), fl, nil, fixed)

	want := strings.Join([]string{
		`sbrt.file file.path="/home/u/proj/a.go" process.pid="2" sbrt.file.class="write" sbrt.syscall="openat"`,
		`sbrt.file file.path="/home/u/.ssh/id" process.pid="2" sbrt.file.class="deny" sbrt.syscall="newfstatat"`,
		`sbrt.file file.path="/etc/shadow" process.pid="3" sbrt.file.class="outside" sbrt.syscall="openat"`,
		`sbrt.file file.path="/etc/shadow" process.pid="3" sbrt.file.class="outside" sbrt.syscall="openat"`,
		`sbrt.file file.path="/proc/self/exe" process.pid="3" sbrt.file.class="sandbox" sbrt.syscall="execve"`,
		`sbrt.file file.path="/home/u/a b" process.pid="4" sbrt.file.class="read" sbrt.syscall="openat"`,
		"",
	}, "\n")
	if got := render(t, out.String()); got != want {
		t.Errorf("log:\n%s\nwant:\n%s", got, want)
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
	pl := &ProcLog{Out: jsonlog.NewWriter(&out)}
	Consume(strings.NewReader(in), nil, pl, fixed)

	want := strings.Join([]string{
		`sbrt.proc.exec process.command_args="[sh -c ls; true]" process.executable.path="/usr/bin/sh" process.parent_pid="1" process.pid="9" process.working_directory="/p" sbrt.syscall="execve"`,
		`sbrt.proc.fork process.parent_pid="1" process.pid="9" sbrt.clone_flags="17" sbrt.syscall="clone"`,
		`sbrt.proc.exec process.command_args="[ls]" process.executable.path="/usr/bin/ls" process.parent_pid="9" process.pid="10" process.working_directory="/p" sbrt.argv.truncated="true" sbrt.syscall="execve"`,
		`sbrt.proc.exec process.executable.path="/usr/bin/ls" process.parent_pid="9" process.pid="11" process.working_directory="/p" sbrt.syscall="execve"`,
		`sbrt.proc.signal process.parent_pid="1" process.pid="9" sbrt.signal="15" sbrt.signal.target="10" sbrt.syscall="kill"`,
		`sbrt.proc.exit process.parent_pid="9" process.pid="10" sbrt.exit_status="signal=15"`,
		`sbrt.proc.exit process.parent_pid="1" process.pid="9" sbrt.exit_status="status=0"`,
		``,
	}, "\n")
	if got := render(t, out.String()); got != want {
		t.Errorf("log:\n%s\nwant:\n%s", got, want)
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
	w := jsonlog.NewWriter(&out)
	code := 3
	WriteRun(w, RunRecord{Time: fixed(), Event: "start", Argv: []string{"sbrt", "x"}})
	Consume(strings.NewReader(in), &FileLog{Policy: p, Out: w}, &ProcLog{Out: w}, fixed)
	WriteRun(w, RunRecord{Time: fixed(), Event: "end", ExitCode: &code})

	want := strings.Join([]string{
		`sbrt.run.start process.command_args="[sbrt x]"`,
		`sbrt.proc.exec process.executable.path="/bin/x\nforged" process.parent_pid="1" process.pid="2" sbrt.syscall="execve"`,
		`sbrt.file file.path="/p/a" process.pid="2" sbrt.file.class="write" sbrt.syscall="openat"`,
		`sbrt.run.end process.exit.code="3"`,
		``,
	}, "\n")
	if strings.Count(out.String(), "\n") != 4 {
		t.Errorf("not one line per record:\n%s", out.String())
	}
	if got := render(t, out.String()); got != want {
		t.Errorf("records:\n%s\nwant:\n%s", got, want)
	}
}

func TestFileAccess(t *testing.T) {
	in := strings.Join([]string{
		`{"kind":"file","pid":2,"syscall":"openat","path":"/p/a","access":"read","open_flags":0}`,
		`{"kind":"file","pid":2,"syscall":"rename","path":"/p/a","access":"rename","role":"from"}`,
		`{"kind":"file","pid":2,"syscall":"rename","path":"/p/b","access":"rename","role":"to"}`,
	}, "\n")
	var out strings.Builder
	p := &policy.Policy{Rules: []policy.Rule{{Path: "/p", Access: policy.Write}}}
	Consume(strings.NewReader(in), &FileLog{Policy: p, Out: jsonlog.NewWriter(&out)}, nil, fixed)
	want := `sbrt.file file.path="/p/a" process.pid="2" sbrt.file.access="read" sbrt.file.class="write" sbrt.file.flags="0" sbrt.syscall="openat"
sbrt.file file.path="/p/a" process.pid="2" sbrt.file.access="rename" sbrt.file.class="write" sbrt.file.role="from" sbrt.syscall="rename"
sbrt.file file.path="/p/b" process.pid="2" sbrt.file.access="rename" sbrt.file.class="write" sbrt.file.role="to" sbrt.syscall="rename"
`
	if got := render(t, out.String()); got != want {
		t.Errorf("records:\n%s\nwant:\n%s", got, want)
	}
}
