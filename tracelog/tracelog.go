package tracelog

import (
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

const timeFormat = "2006-01-02T15:04:05.000"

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

func (l *FileLog) add(now time.Time, r inner.Record) {
	class := l.Policy.Classify(r.Path, SandboxLocal)
	fmt.Fprintf(l.Out, "%s %d %s %s %s\n", now.Format(timeFormat), r.Pid, r.Syscall, class, logPath(r.Path))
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

func (l *ProcLog) add(now time.Time, r inner.Record) {
	var details string
	switch r.Event {
	case "exec":
		details = fmt.Sprintf("%s %s cwd=%s", logPath(r.Path), jsonArray(r.Argv), logPath(r.Cwd))
		if r.Truncated {
			details += " truncated"
		}
		l.execs.add(path.Base(r.Path))
	case "fork":
		details = r.Syscall
		if r.Flags != 0 {
			details += fmt.Sprintf(" flags=%#x", r.Flags)
		}
	case "signal":
		details = fmt.Sprintf("%s sig=%d target=%d", r.Syscall, r.Signal, r.Target)
	case "exit":
		details = r.Status
	default:
		return
	}
	fmt.Fprintf(l.Out, "%s %d %d %s %s\n", now.Format(timeFormat), r.Pid, r.PPid, r.Event, details)
}

// logPath quotes paths that could break a log line or be mistaken for a quoted
// one; names come from inside the sandbox and must not be able to forge lines.
func logPath(p string) string {
	if strings.HasPrefix(p, `"`) || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return strconv.Quote(p)
	}
	return p
}

func jsonArray(ss []string) string {
	if ss == nil {
		ss = []string{}
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(ss)
	return strings.TrimSuffix(b.String(), "\n")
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
