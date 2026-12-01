package tracelog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/leftmike/sbrt/inner"
	"github.com/leftmike/sbrt/policy"
)

var SandboxLocal = []string{"/proc", "/dev", "/tmp", "/run/sbrt"}

type LockedWriter struct {
	mu sync.Mutex
	W  io.Writer
}

func (l *LockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.W.Write(b)
}

type counter struct {
	mu     sync.Mutex
	counts map[string]int
}

func (c *counter) add(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counts == nil {
		c.counts = map[string]int{}
	}
	c.counts[key]++
}

func (c *counter) sorted() ([]string, map[string]int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys := make([]string, 0, len(c.counts))
	counts := make(map[string]int, len(c.counts))
	for k, n := range c.counts {
		keys = append(keys, k)
		counts[k] = n
	}
	sort.Slice(keys, func(i, j int) bool {
		if counts[keys[i]] != counts[keys[j]] {
			return counts[keys[i]] > counts[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys, counts
}

type FileLog struct {
	Policy *policy.Policy
	Out    io.Writer
	missed counter
}

type fileRecord struct {
	Time    time.Time `json:"time"`
	Type    string    `json:"type"`
	Pid     uint32    `json:"pid"`
	Syscall string    `json:"syscall,omitempty"`
	Class   string    `json:"class"`
	Path    string    `json:"path"`
}

func (l *FileLog) add(now time.Time, r inner.Record) {
	class := l.Policy.Classify(r.Path, SandboxLocal)
	writeRecord(l.Out, fileRecord{Time: now, Type: "file", Pid: r.Pid, Syscall: r.Syscall, Class: class, Path: r.Path})
	if class == policy.ClassDeny || class == policy.ClassOutside {
		l.missed.add(r.Path)
	}
}

func (l *FileLog) Missed() []string {
	keys, _ := l.missed.sorted()
	return keys
}

type ProcLog struct {
	Out   io.Writer
	execs counter
}

type procRecord struct {
	Time      time.Time `json:"time"`
	Type      string    `json:"type"`
	Pid       uint32    `json:"pid"`
	PPid      uint32    `json:"ppid,omitempty"`
	Event     string    `json:"event"`
	Syscall   string    `json:"syscall,omitempty"`
	Path      string    `json:"path,omitempty"`
	Argv      []string  `json:"argv,omitempty"`
	Truncated bool      `json:"truncated,omitempty"`
	Cwd       string    `json:"cwd,omitempty"`
	Flags     uint64    `json:"flags,omitempty"`
	Signal    int       `json:"signal,omitempty"`
	Target    int32     `json:"target,omitempty"`
	Status    string    `json:"status,omitempty"`
}

func (l *ProcLog) add(now time.Time, r inner.Record) {
	rec := procRecord{Time: now, Type: "proc", Pid: r.Pid, PPid: r.PPid, Event: r.Event}
	switch r.Event {
	case "exec":
		rec.Syscall, rec.Path, rec.Argv, rec.Truncated, rec.Cwd = r.Syscall, r.Path, r.Argv, r.Truncated, r.Cwd
		l.execs.add(path.Base(r.Path))
	case "fork":
		rec.Syscall, rec.Flags = r.Syscall, r.Flags
	case "signal":
		rec.Syscall, rec.Signal, rec.Target = r.Syscall, r.Signal, r.Target
	case "exit":
		rec.Status = r.Status
	default:
		return
	}
	writeRecord(l.Out, rec)
}

type RunRecord struct {
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	Event    string    `json:"event"`
	Argv     []string  `json:"argv,omitempty"`
	Cwd      string    `json:"cwd,omitempty"`
	Config   string    `json:"config,omitempty"`
	Version  string    `json:"version,omitempty"`
	ExitCode *int      `json:"exit_code,omitempty"`
	Error    string    `json:"error,omitempty"`
}

func WriteRun(w io.Writer, r RunRecord) error {
	r.Type = "run"
	return writeRecord(w, r)
}

// writeRecord writes one JSON line in a single Write, so records from
// concurrent writers sharing a LockedWriter never interleave.
func writeRecord(w io.Writer, v any) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(b.Bytes())
	return err
}

// logPath quotes paths that could break a summary line or be mistaken for a
// quoted one; names come from inside the sandbox.
func logPath(p string) string {
	if strings.HasPrefix(p, `"`) || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return strconv.Quote(p)
	}
	return p
}

func (l *ProcLog) Summary(limit int) string {
	names, counts := l.execs.sorted()
	if len(names) == 0 {
		return ""
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	shown := make([]string, 0, limit)
	for i, name := range names {
		if i == limit {
			break
		}
		shown = append(shown, fmt.Sprintf("%s ×%d", logPath(name), counts[name]))
	}
	more := ""
	if len(names) > limit {
		more = ", …"
	}
	noun := "processes"
	if total == 1 {
		noun = "process"
	}
	return fmt.Sprintf("sbrt: ran %d %s: %s%s", total, noun, strings.Join(shown, ", "), more)
}

// Consume routes records from the sandbox to the file and process logs; either may be nil.
func Consume(r io.Reader, files *FileLog, procs *ProcLog, now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	dec := json.NewDecoder(r)
	for {
		var rec inner.Record
		if err := dec.Decode(&rec); err != nil {
			return
		}
		switch {
		case rec.Kind == inner.KindFile && files != nil:
			files.add(now(), rec)
		case rec.Kind == inner.KindProc && procs != nil:
			procs.add(now(), rec)
		}
	}
}

func FilesSummary(paths []string, home string, limit int) string {
	if len(paths) == 0 {
		return ""
	}
	noun := "paths"
	if len(paths) == 1 {
		noun = "path"
	}
	shown := make([]string, 0, limit)
	for i, p := range paths {
		if i == limit {
			break
		}
		if p == home {
			p = "~"
		} else if strings.HasPrefix(p, home+"/") {
			p = "~" + p[len(home):]
		}
		shown = append(shown, logPath(p))
	}
	more := ""
	if len(paths) > limit {
		more = ", …"
	}
	return fmt.Sprintf("sbrt: %d %s outside your grants: %s%s", len(paths), noun, strings.Join(shown, ", "), more)
}
