package tracelog

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/leftmike/sbrt/inner"
	"github.com/leftmike/sbrt/jsonlog"
	"github.com/leftmike/sbrt/policy"
)

var SandboxLocal = []string{"/proc", "/dev", "/tmp", "/run/sbrt"}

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
	Out    *jsonlog.Writer
	missed counter
}

func (l *FileLog) add(now time.Time, r inner.Record) {
	class := l.Policy.Classify(r.Path, SandboxLocal)
	sev := jsonlog.Info
	if class == policy.ClassDeny || class == policy.ClassOutside {
		sev = jsonlog.Warn
		l.missed.add(r.Path)
	}
	attrs := []jsonlog.Attr{jsonlog.Int("process.pid", int64(r.Pid))}
	if r.Syscall != "" {
		attrs = append(attrs, jsonlog.Str("sbrt.syscall", r.Syscall))
	}
	if r.Access != "" {
		attrs = append(attrs, jsonlog.Str("sbrt.file.access", r.Access))
	}
	if r.OpenFlags != nil {
		attrs = append(attrs, jsonlog.Int("sbrt.file.flags", int64(*r.OpenFlags)))
	}
	if r.Role != "" {
		attrs = append(attrs, jsonlog.Str("sbrt.file.role", r.Role))
	}
	attrs = append(attrs, jsonlog.Str("sbrt.file.class", class), jsonlog.Str("file.path", r.Path))
	l.Out.Emit("sbrt.file", now, sev, attrs...)
}

func (l *FileLog) Missed() []string {
	keys, _ := l.missed.sorted()
	return keys
}

type ProcLog struct {
	Out   *jsonlog.Writer
	execs counter
}

func (l *ProcLog) add(now time.Time, r inner.Record) {
	attrs := []jsonlog.Attr{jsonlog.Int("process.pid", int64(r.Pid))}
	if r.PPid != 0 {
		attrs = append(attrs, jsonlog.Int("process.parent_pid", int64(r.PPid)))
	}
	if r.Syscall != "" && r.Event != "exit" {
		attrs = append(attrs, jsonlog.Str("sbrt.syscall", r.Syscall))
	}
	switch r.Event {
	case "exec":
		attrs = append(attrs, jsonlog.Str("process.executable.path", r.Path))
		if r.Argv != nil {
			attrs = append(attrs, jsonlog.Strs("process.command_args", r.Argv))
		}
		if r.Truncated {
			attrs = append(attrs, jsonlog.Bool("sbrt.argv.truncated", true))
		}
		if r.Cwd != "" {
			attrs = append(attrs, jsonlog.Str("process.working_directory", r.Cwd))
		}
		for _, name := range slices.Sorted(maps.Keys(r.Env)) {
			attrs = append(attrs, jsonlog.Str("process.environment_variable."+name, r.Env[name]))
		}
		l.execs.add(path.Base(r.Path))
	case "fork":
		if r.Flags != 0 {
			attrs = append(attrs, jsonlog.Int("sbrt.clone_flags", int64(r.Flags)))
		}
	case "signal":
		attrs = append(attrs, jsonlog.Int("sbrt.signal", int64(r.Signal)), jsonlog.Int("sbrt.signal.target", int64(r.Target)))
	case "exit":
		attrs = append(attrs, jsonlog.Str("sbrt.exit_status", r.Status))
	default:
		return
	}
	l.Out.Emit("sbrt.proc."+r.Event, now, jsonlog.Info, attrs...)
}

type RunRecord struct {
	Time     time.Time
	Event    string
	Argv     []string
	Cwd      string
	Config   string
	ExitCode *int
	Error    string
}

func WriteRun(w *jsonlog.Writer, r RunRecord, attrs ...jsonlog.Attr) error {
	if r.Argv != nil {
		attrs = append(attrs, jsonlog.Strs("process.command_args", r.Argv))
	}
	if r.Cwd != "" {
		attrs = append(attrs, jsonlog.Str("process.working_directory", r.Cwd))
	}
	if r.Config != "" {
		attrs = append(attrs, jsonlog.Str("sbrt.config", r.Config))
	}
	sev := jsonlog.Info
	if r.ExitCode != nil {
		attrs = append(attrs, jsonlog.Int("process.exit.code", int64(*r.ExitCode)))
	}
	if r.Error != "" {
		attrs = append(attrs, jsonlog.Str("error.message", r.Error))
		sev = jsonlog.Error
	}
	return w.Emit("sbrt.run."+r.Event, r.Time, sev, attrs...)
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
