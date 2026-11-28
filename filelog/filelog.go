package filelog

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/leftmike/sbrt/policy"
)

var SandboxLocal = []string{"/proc", "/dev", "/tmp", "/run/sbrt"}

type record struct {
	Pid     uint32 `json:"pid"`
	Syscall string `json:"syscall"`
	Path    string `json:"path"`
}

type Logger struct {
	Policy *policy.Policy
	Out    io.Writer
	Now    func() time.Time

	mu     sync.Mutex
	missed map[string]int
}

func (l *Logger) Consume(r io.Reader) {
	w := bufio.NewWriter(l.Out)
	defer w.Flush()
	now := l.Now
	if now == nil {
		now = time.Now
	}
	dec := json.NewDecoder(r)
	for {
		var rec record
		if err := dec.Decode(&rec); err != nil {
			return
		}
		class := l.Policy.Classify(rec.Path, SandboxLocal)
		fmt.Fprintf(w, "%s %d %s %s %s\n", now().Format("2006-01-02T15:04:05.000"),
			rec.Pid, rec.Syscall, class, rec.Path)
		if class == policy.ClassDeny || class == policy.ClassOutside {
			l.mu.Lock()
			if l.missed == nil {
				l.missed = map[string]int{}
			}
			l.missed[rec.Path]++
			l.mu.Unlock()
		}
	}
}

func (l *Logger) Missed() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	paths := make([]string, 0, len(l.missed))
	for p := range l.missed {
		paths = append(paths, p)
	}
	sort.Slice(paths, func(i, j int) bool {
		ci, cj := l.missed[paths[i]], l.missed[paths[j]]
		if ci != cj {
			return ci > cj
		}
		return paths[i] < paths[j]
	})
	return paths
}

func Summary(paths []string, home string, limit int) string {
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
		shown = append(shown, p)
	}
	more := ""
	if len(paths) > limit {
		more = ", …"
	}
	return fmt.Sprintf("sbrt: %d %s outside your grants: %s%s", len(paths), noun, strings.Join(shown, ", "), more)
}
