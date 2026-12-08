package tracelog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/inner"
	"github.com/leftmike/sbrt/otlp"
	"github.com/leftmike/sbrt/policy"
)

func records(t *testing.T, recs ...inner.Record) string {
	t.Helper()
	var b strings.Builder
	for _, r := range recs {
		j, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(j)
		b.WriteByte('\n')
	}
	return b.String()
}

func decodeLines(t *testing.T, out string, n int) []map[string]any {
	t.Helper()
	if lines := strings.Count(out, "\n"); lines != n {
		t.Fatalf("each record must be exactly one line, got %d:\n%s", lines, out)
	}
	events, err := otlp.Read(strings.NewReader(out))
	if err != nil || len(events) != n {
		t.Fatalf("%d events, %v:\n%s", len(events), err, out)
	}
	var recs []map[string]any
	for _, e := range events {
		recs = append(recs, e.Attrs)
	}
	return recs
}

func TestFileLogCannotBeForged(t *testing.T) {
	forged := "/home/u/proj/x\n{\"type\":\"file\",\"class\":\"read\",\"path\":\"/harmless\"}"
	var out strings.Builder
	fl := &FileLog{Policy: &policy.Policy{Rules: []policy.Rule{{Path: "/home/u/proj", Access: policy.Write}}}, Out: otlp.NewWriter(&out, nil)}
	Consume(strings.NewReader(records(t,
		inner.Record{Kind: inner.KindFile, Pid: 7, Syscall: "openat", Path: forged},
		inner.Record{Kind: inner.KindFile, Pid: 7, Syscall: "openat", Path: "/home/u/proj/<a&b>"},
	)), fl, nil, fixed)

	recs := decodeLines(t, out.String(), 2)
	if recs[0]["file.path"] != forged || recs[0]["sbrt.file.class"] != "write" {
		t.Errorf("forged path: %v", recs[0])
	}
	if !strings.Contains(out.String(), `"/home/u/proj/<a&b>"`) {
		t.Errorf("paths should not be HTML-escaped: %s", out.String())
	}
}

func TestProcLogCannotBeForged(t *testing.T) {
	var out strings.Builder
	pl := &ProcLog{Out: otlp.NewWriter(&out, nil)}
	path := "/tmp/evil\r\n{\"type\":\"proc\"}"
	Consume(strings.NewReader(records(t, inner.Record{
		Kind: inner.KindProc, Pid: 3, PPid: 1, Syscall: "execve", Event: "exec",
		Path: path, Argv: []string{"a\nb"}, Cwd: "/w\nx",
	})), nil, pl, fixed)
	if strings.Contains(strings.TrimSuffix(out.String(), "\n"), "\r") {
		t.Fatalf("raw carriage return in log: %q", out.String())
	}
	r := decodeLines(t, out.String(), 1)[0]
	if r["process.executable.path"] != path || r["process.working_directory"] != "/w\nx" {
		t.Errorf("record: %v", r)
	}
}

func TestClassifyEdges(t *testing.T) {
	p := &policy.Policy{
		Rules: []policy.Rule{
			{Path: "/", Access: policy.Read},
			{Path: "/home/u/proj", Access: policy.Write},
			{Path: "/home/u/secrets", Access: policy.Deny},
			{Path: "/home/u/secrets/public.pem", Access: policy.Read},
			{Path: "/tmp", Access: policy.Write},
		},
		Masks:        []policy.Rule{{Path: "/home/u/proj/agent.hcl", Access: policy.Deny}},
		Placeholders: []string{"/work"},
	}
	cases := map[string]string{
		"/":                               policy.ClassRead,
		"/etc/passwd":                     policy.ClassRead,
		"/home/u/proj/agent.hcl":          policy.ClassSbrt,
		"/home/u/proj/agent.hcl.bak":      policy.ClassWrite,
		"/home/u/secrets/private.pem":     policy.ClassDeny,
		"/home/u/secrets/public.pem":      policy.ClassRead,
		"/home/u/secrets/public.pem.orig": policy.ClassDeny,
		"/tmp":                            policy.ClassWrite,
		"/tmp/x":                          policy.ClassWrite,
		"/proc/1/status":                  policy.ClassSandbox,
		"/run/sbrt/proxy.sock":            policy.ClassSandbox,
		"/home/u/proj/../secrets/k":       policy.ClassDeny,
		"/home/u/proj/":                   policy.ClassWrite,
		"/work":                           policy.ClassSandbox,
		"/work/x":                         policy.ClassRead,
	}
	for path, want := range cases {
		if got := p.Classify(path, SandboxLocal); got != want {
			t.Errorf("Classify(%q) = %s, want %s", path, got, want)
		}
	}
	if got := (&policy.Policy{}).Classify("/anything", SandboxLocal); got != policy.ClassOutside {
		t.Errorf("no rules at all: %s", got)
	}
}

func TestMissedCountsAndOrder(t *testing.T) {
	p := &policy.Policy{Rules: []policy.Rule{
		{Path: "/home/u", Access: policy.Read},
		{Path: "/home/u/.ssh", Access: policy.Deny},
	}}
	var recs []inner.Record
	add := func(path string, n int) {
		for i := 0; i < n; i++ {
			recs = append(recs, inner.Record{Kind: inner.KindFile, Pid: 1, Syscall: "openat", Path: path})
		}
	}
	add("/etc/b", 2)
	add("/home/u/.ssh/id", 3)
	add("/etc/a", 2)
	add("/home/u/notes", 9)
	add("/proc/self/maps", 9)
	add("/etc/c", 1)

	var out strings.Builder
	fl := &FileLog{Policy: p, Out: otlp.NewWriter(&out, nil)}
	Consume(strings.NewReader(records(t, recs...)), fl, nil, fixed)

	want := []string{"/home/u/.ssh/id", "/etc/a", "/etc/b", "/etc/c"}
	if got := fl.Missed(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("missed %v, want %v: deny and outside only, most frequent first, ties by name, each once", got, want)
	}
	if s := FilesSummary(fl.Missed(), "/home/u", 2); s != "sbrt: 4 paths outside your grants: ~/.ssh/id, /etc/a, …" {
		t.Errorf("summary: %q", s)
	}
	if got := strings.Count(out.String(), "\n"); got != len(recs) {
		t.Errorf("every record is still logged: %d lines for %d records", got, len(recs))
	}
}

func TestSummariesQuoteControlCharacters(t *testing.T) {
	evil := "/home/u/\x1b]0;pwned\x07name"
	if s := FilesSummary([]string{evil}, "/home/u", 5); strings.ContainsAny(s, "\x1b\x07") ||
		!strings.Contains(s, `"~/\x1b]0;pwned\aname"`) {
		t.Errorf("files summary: %q", s)
	}
	var out strings.Builder
	pl := &ProcLog{Out: otlp.NewWriter(&out, nil)}
	Consume(strings.NewReader(records(t, inner.Record{
		Kind: inner.KindProc, Pid: 3, PPid: 1, Event: "exec", Path: "/tmp/\x1b[2Jtool",
	})), nil, pl, fixed)
	if s := pl.Summary(5); strings.Contains(s, "\x1b") || !strings.Contains(s, `"\x1b[2Jtool" ×1`) {
		t.Errorf("process summary: %q", s)
	}
}
