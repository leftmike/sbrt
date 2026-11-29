package policy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/leftmike/sbrt/config"
)

type Access int

const (
	Deny Access = iota
	Read
	Write
)

func (a Access) String() string {
	switch a {
	case Deny:
		return "deny"
	case Read:
		return "read"
	case Write:
		return "write"
	}
	return fmt.Sprintf("Access(%d)", int(a))
}

// Rule is one mount. Path is where it lands inside the sandbox; Written is
// the path as the config spelled it, when symlinks moved it elsewhere.
type Rule struct {
	Path    string
	Source  string
	Access  Access
	Dir     bool
	Origin  string
	Written string
	Pin     bool
}

type Skip struct {
	Path   string
	Origin string
	Reason string
}

type Policy struct {
	Rules        []Rule
	Placeholders []string
	Masks        []Rule
	Skipped      []Skip
	Allow        []HostPattern
	Deny         []HostPattern
	Passthrough  []HostPattern
	Env          []string
	EnvMissing   []string
	Inspect      bool
	TrustDests   []string
	Home         string
	Cwd          string
	Command      []string
}

type Input struct {
	Config  *config.Config
	Home    string
	Cwd     string
	Environ []string
	Command []string
	Inspect bool
}

func Resolve(in Input) (*Policy, error) {
	p := &Policy{
		Home:    filepath.Clean(in.Home),
		Cwd:     filepath.Clean(in.Cwd),
		Command: in.Command,
	}
	cfg := in.Config

	if err := p.resolvePaths(cfg); err != nil {
		return nil, err
	}
	p.resolvePlaceholders()
	p.resolveMasks(cfg)
	p.pinCarveOuts()

	var err error
	if p.Allow, err = parsePatterns(cfg.Allow); err != nil {
		return nil, err
	}
	if p.Deny, err = parsePatterns(cfg.DenyNet); err != nil {
		return nil, err
	}
	if p.Passthrough, err = parsePatterns(cfg.Passthrough); err != nil {
		return nil, err
	}
	p.Inspect = in.Inspect && len(p.Allow) > 0
	var reserved map[string]bool
	if p.Inspect {
		reserved = inspectEnv()
		p.TrustDests = p.trustDests()
	}
	if p.Env, p.EnvMissing, err = resolveEnv(cfg.Env, in.Environ, p.Home, reserved); err != nil {
		return nil, err
	}
	return p, nil
}

func ExpandPath(path, home, cwd string) (string, error) {
	switch {
	case path == "":
		return "", errors.New("empty path")
	case path == "~":
		return filepath.Clean(home), nil
	case strings.HasPrefix(path, "~/"):
		return filepath.Join(home, path[2:]), nil
	case strings.HasPrefix(path, "~"):
		return "", fmt.Errorf("%q: only ~ and ~/ are supported", path)
	case filepath.IsAbs(path):
		return filepath.Clean(path), nil
	}
	return filepath.Join(cwd, path), nil
}

func (p *Policy) resolvePaths(cfg *config.Config) error {
	byPath := map[string]Rule{}
	add := func(entries []config.Entry, a Access) error {
		for _, e := range entries {
			path, err := ExpandPath(e.Value, p.Home, p.Cwd)
			if err != nil {
				return fmt.Errorf("%s: %w", e.Origin, err)
			}
			if r, ok := byPath[path]; ok && r.Access <= a {
				continue
			}
			byPath[path] = Rule{Path: path, Access: a, Origin: e.Origin}
		}
		return nil
	}
	if err := add(cfg.Write, Write); err != nil {
		return err
	}
	if err := add(cfg.Read, Read); err != nil {
		return err
	}
	if err := add(cfg.Deny, Deny); err != nil {
		return err
	}

	var rules []Rule
	for _, r := range byPath {
		src, err := filepath.EvalSymlinks(r.Path)
		if err != nil {
			p.Skipped = append(p.Skipped, Skip{r.Path, r.Origin, skipReason(err)})
			continue
		}
		fi, err := os.Stat(src)
		if err != nil {
			p.Skipped = append(p.Skipped, Skip{r.Path, r.Origin, skipReason(err)})
			continue
		}
		r.Source = src
		r.Dir = fi.IsDir()
		rules = append(rules, r)
	}
	sortRules(rules)
	rules = p.place(rules)

	for _, r := range rules {
		if r.Access == Deny {
			if n := nearest(p.Rules, r.Path); n == nil || n.Access == Deny {
				p.Skipped = append(p.Skipped, Skip{r.Path, r.Origin, "not inside a grant"})
				continue
			}
		}
		p.Rules = append(p.Rules, r)
	}
	sort.Slice(p.Skipped, func(i, j int) bool { return p.Skipped[i].Path < p.Skipped[j].Path })
	return nil
}

// place moves each rule to where its path resolves inside the sandbox, using
// the rules placed before it; two rules landing on one path keep the stricter.
func (p *Policy) place(rules []Rule) []Rule {
	var placed []Rule
	at := map[string]int{}
	for _, r := range rules {
		dest, err := SandboxPath(r.Path, placed)
		if err != nil {
			p.Skipped = append(p.Skipped, Skip{r.Path, r.Origin, skipReason(err)})
			continue
		}
		if dest != r.Path {
			r.Written, r.Path = r.Path, dest
		}
		if i, ok := at[dest]; ok {
			if r.Access < placed[i].Access {
				placed[i] = r
			}
			continue
		}
		at[dest] = len(placed)
		placed = append(placed, r)
	}
	sortRules(placed)
	return placed
}

// pinCarveOuts protects read-only and hidden paths inside a write grant. The
// directories between the grant and such a path are writable, so the sandbox
// could rename one aside and recreate the path with its own contents. A mount
// point can't be renamed or removed, so each of those directories is bound
// onto itself: still writable, but fixed in place.
func (p *Policy) pinCarveOuts() {
	exists := map[string]bool{}
	for _, r := range p.Rules {
		exists[r.Path] = true
	}
	var pins []Rule
	protect := func(path string) {
		var anc *Rule
		for i := range p.Rules {
			r := &p.Rules[i]
			if r.Path != path && covers(r.Path, path) && (anc == nil || len(r.Path) > len(anc.Path)) {
				anc = r
			}
		}
		if anc == nil || anc.Access != Write {
			return
		}
		for d := filepath.Dir(path); d != anc.Path && covers(anc.Path, d); d = filepath.Dir(d) {
			if exists[d] {
				break
			}
			exists[d] = true
			pins = append(pins, Rule{
				Path: d, Source: filepath.Join(anc.Source, strings.TrimPrefix(d, anc.Path)),
				Access: Write, Dir: true, Origin: "sbrt", Pin: true,
			})
		}
	}
	for _, r := range p.Rules {
		if r.Access != Write {
			protect(r.Path)
		}
	}
	for _, m := range p.Masks {
		protect(m.Path)
	}
	if len(pins) > 0 {
		p.Rules = append(p.Rules, pins...)
		sortRules(p.Rules)
	}
}

func skipReason(err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return "missing"
	}
	if errors.Is(err, fs.ErrPermission) {
		return "permission denied"
	}
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, errSymlinkLoop) || strings.Contains(err.Error(), "too many links") {
		return "symlink loop"
	}
	return err.Error()
}

func depth(path string) int {
	if path == "/" {
		return 0
	}
	return strings.Count(path, "/")
}

func sortRules(rules []Rule) {
	sort.Slice(rules, func(i, j int) bool {
		di, dj := depth(rules[i].Path), depth(rules[j].Path)
		if di != dj {
			return di < dj
		}
		return rules[i].Path < rules[j].Path
	})
}

func covers(ancestor, path string) bool {
	return ancestor == path || ancestor == "/" || strings.HasPrefix(path, ancestor+"/")
}

func nearest(rules []Rule, path string) *Rule {
	var best *Rule
	for i := range rules {
		if covers(rules[i].Path, path) && (best == nil || len(rules[i].Path) > len(best.Path)) {
			best = &rules[i]
		}
	}
	return best
}

func (p *Policy) present(path string) bool {
	n := nearest(p.Rules, path)
	if n == nil {
		return false
	}
	if n.Access == Deny {
		return n.Path == path && n.Dir
	}
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func (p *Policy) resolvePlaceholders() {
	for _, path := range []string{p.Home, p.Cwd} {
		if p.present(path) {
			continue
		}
		if len(p.Placeholders) > 0 && p.Placeholders[0] == path {
			continue
		}
		p.Placeholders = append(p.Placeholders, path)
	}
}

func (p *Policy) resolveMasks(cfg *config.Config) {
	candidates := []string{config.Dir(p.Home)}
	if cfg.File != "" {
		candidates = append(candidates, cfg.File)
	}
	seen := map[string]bool{}
	for _, path := range candidates {
		path = filepath.Clean(path)
		if seen[path] {
			continue
		}
		seen[path] = true
		fi, err := os.Stat(path)
		if err != nil {
			continue
		}
		dest, err := SandboxPath(path, p.Rules)
		if err != nil {
			continue
		}
		if n := nearest(p.Rules, dest); n == nil || n.Access == Deny {
			continue
		}
		m := Rule{Path: dest, Access: Deny, Dir: fi.IsDir(), Origin: "sbrt"}
		if dest != path {
			m.Written = path
		}
		p.Masks = append(p.Masks, m)
	}
	sortRules(p.Masks)

	var kept []Rule
	for _, m := range p.Masks {
		if n := nearest(kept, m.Path); n != nil && n.Dir {
			continue
		}
		kept = append(kept, m)
	}
	p.Masks = kept
}

func parsePatterns(entries []config.Entry) ([]HostPattern, error) {
	var pats []HostPattern
	for _, e := range entries {
		hp, err := ParseHostPattern(e.Value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Origin, err)
		}
		hp.Origin = e.Origin
		pats = append(pats, hp)
	}
	return pats, nil
}

func (p *Policy) Covering(path string) *Rule {
	return nearest(p.Rules, path)
}

const (
	ClassWrite   = "write"
	ClassRead    = "read"
	ClassDeny    = "deny"
	ClassOutside = "outside"
	ClassSbrt    = "sbrt"
	ClassSandbox = "sandbox"
)

// Classify says how a path seen inside the sandbox relates to the policy. local
// lists sandbox-only mounts (e.g. /proc, /tmp); placeholders count only exactly.
func (p *Policy) Classify(path string, local []string) string {
	path = filepath.Clean(path)
	if resolved, err := SandboxPath(path, p.Rules); err == nil {
		path = resolved
	}
	for _, m := range p.Masks {
		if covers(m.Path, path) {
			return ClassSbrt
		}
	}
	r := nearest(p.Rules, path)
	ruleLen := -1
	if r != nil {
		ruleLen = len(r.Path)
	}
	for _, l := range local {
		if covers(l, path) && len(l) > ruleLen {
			return ClassSandbox
		}
	}
	for _, ph := range p.Placeholders {
		if ph == path && len(ph) > ruleLen {
			return ClassSandbox
		}
	}
	if r == nil {
		return ClassOutside
	}
	return r.Access.String()
}
