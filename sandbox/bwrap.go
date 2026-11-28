package sandbox

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/leftmike/sbrt/policy"
)

const (
	InnerDir  = "/run/sbrt"
	InnerPath = InnerDir + "/sbrt"
)

type Options struct {
	Self       string
	StatusFD   int
	SeccompFD  int
	JobControl bool
}

type mountOp struct {
	depth int
	prio  int
	args  []string
}

func depth(path string) int {
	if path == "/" {
		return 0
	}
	return strings.Count(path, "/")
}

func BwrapArgs(p *policy.Policy, opts Options) ([]string, error) {
	if r := p.Covering(InnerDir); r != nil && r.Access != policy.Deny {
		return nil, fmt.Errorf("%s: granting %s covers %s, which is reserved for sbrt", r.Origin, r.Path, InnerDir)
	}

	args := []string{"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--as-pid-1",
		"--cap-drop", "ALL", "--clearenv"}
	if opts.StatusFD > 0 {
		args = append(args, "--json-status-fd", strconv.Itoa(opts.StatusFD))
	}
	if opts.SeccompFD > 0 {
		args = append(args, "--seccomp", strconv.Itoa(opts.SeccompFD))
	}
	for _, kv := range p.Env {
		k, v, _ := strings.Cut(kv, "=")
		args = append(args, "--setenv", k, v)
	}

	var ops []mountOp
	var remount []string
	ops = append(ops,
		mountOp{1, 0, []string{"--proc", "/proc"}},
		mountOp{1, 0, []string{"--dev", "/dev"}},
		mountOp{1, 0, []string{"--tmpfs", "/tmp"}},
	)
	for _, path := range p.Placeholders {
		ops = append(ops, mountOp{depth(path), 1, []string{"--tmpfs", path}})
		remount = append(remount, path)
	}
	for _, r := range p.Rules {
		ops = append(ops, mountOp{depth(r.Path), 2, ruleArgs(r)})
		if r.Access == policy.Deny && r.Dir {
			remount = append(remount, r.Path)
		}
	}
	sort.SliceStable(ops, func(i, j int) bool {
		if ops[i].depth != ops[j].depth {
			return ops[i].depth < ops[j].depth
		}
		return ops[i].prio < ops[j].prio
	})
	for _, op := range ops {
		args = append(args, op.args...)
	}

	for _, m := range p.Masks {
		args = append(args, ruleArgs(m)...)
		if m.Dir {
			remount = append(remount, m.Path)
		}
	}
	args = append(args, "--ro-bind", opts.Self, InnerPath)
	for _, path := range remount {
		args = append(args, "--remount-ro", path)
	}

	args = append(args, "--chdir", p.Cwd, "--", InnerPath, "__inner")
	if opts.JobControl {
		args = append(args, "--job-control")
	}
	args = append(args, "--")
	return append(args, p.Command...), nil
}

func ruleArgs(r policy.Rule) []string {
	switch r.Access {
	case policy.Read:
		return []string{"--ro-bind", r.Source, r.Path}
	case policy.Write:
		return []string{"--bind", r.Source, r.Path}
	}
	if r.Dir {
		return []string{"--tmpfs", r.Path}
	}
	return []string{"--ro-bind", "/dev/null", r.Path}
}

func FormatCommand(bin string, args []string) string {
	var b strings.Builder
	b.WriteString(quote(bin))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			b.WriteString(" \\\n    --")
			for _, c := range args[i+1:] {
				b.WriteString(" " + quote(c))
			}
			break
		}
		if strings.HasPrefix(a, "--") {
			b.WriteString(" \\\n    ")
		} else {
			b.WriteString(" ")
		}
		b.WriteString(quote(a))
		if a == "--setenv" && i+2 < len(args) {
			b.WriteString(" " + quote(args[i+1]) + " '…'")
			i += 2
		}
	}
	return b.String()
}

func quote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("-_./=:@,+%", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
