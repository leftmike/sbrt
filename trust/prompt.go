package trust

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/leftmike/sbrt/config"
	"github.com/leftmike/sbrt/policy"
)

func Summary(cfg *config.Config, home, projectDir string) string {
	var lines []string
	add := func(risky bool, format string, args ...any) {
		mark := "   "
		if risky {
			mark = " ! "
		}
		lines = append(lines, mark+fmt.Sprintf(format, args...))
	}
	paths := []struct {
		label   string
		entries []config.Entry
		grant   bool
	}{
		{"read ", cfg.Read, true},
		{"write", cfg.Write, true},
		{"deny ", cfg.Deny, false},
	}
	for _, p := range paths {
		for _, e := range p.entries {
			abs, err := policy.ExpandPath(e.Value, home, projectDir)
			if err != nil {
				abs = e.Value
			}
			outside := abs != projectDir && !strings.HasPrefix(abs, projectDir+"/")
			if p.grant && outside {
				add(true, "%s %s   (outside the project)", p.label, abs)
			} else {
				add(false, "%s %s", p.label, abs)
			}
		}
	}
	for _, e := range cfg.Env {
		if _, _, ok := strings.Cut(e.Value, "="); ok {
			add(true, "env   sets %s", e.Value)
		} else {
			add(true, "env   passes %s", e.Value)
		}
	}
	for _, e := range cfg.Allow {
		add(true, "allow %s", e.Value)
	}
	for _, e := range cfg.DenyNet {
		add(false, "deny  %s (network)", e.Value)
	}
	if len(lines) == 0 {
		return "   (nothing)\n"
	}
	return strings.Join(lines, "\n") + "\n"
}

func Diff(old, new string) string {
	a := splitLines(old)
	b := splitLines(new)
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			out.WriteString("    " + a[i] + "\n")
			i++
			j++
		case i < len(a) && (j == len(b) || lcs[i+1][j] >= lcs[i][j+1]):
			out.WriteString("  - " + a[i] + "\n")
			i++
		default:
			out.WriteString("  + " + b[j] + "\n")
			j++
		}
	}
	return out.String()
}

func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func Describe(w io.Writer, path string, status Status, old string, content []byte,
	cfg *config.Config, home, projectDir string) {

	if status == Changed {
		fmt.Fprintf(w, "%s has changed since it was trusted:\n%s\n", path, Diff(old, string(content)))
	} else {
		fmt.Fprintf(w, "%s has not been trusted before.\n\n", path)
	}
	fmt.Fprintf(w, "It replaces your global config for this directory and grants:\n%s\n", Summary(cfg, home, projectDir))
}

func Ask(r io.Reader, w io.Writer, question string) bool {
	fmt.Fprintf(w, "%s [y/N] ", question)
	line, _ := bufio.NewReader(r).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}
