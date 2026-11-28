package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/config"
)

func mkdirs(t *testing.T, root string, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func resolveIn(t *testing.T, root string, cfg *config.Config) *Policy {
	t.Helper()
	p, err := Resolve(Input{Config: cfg, Home: filepath.Join(root, "home"), Cwd: filepath.Join(root, "home")})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSpecificityIsByPathComponent(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "a/b", "a/bc", "home")
	p := resolveIn(t, root, &config.Config{
		Read: entries(filepath.Join(root, "a")),
		Deny: entries(filepath.Join(root, "a/b")),
	})
	local := []string{}
	if got := p.Classify(filepath.Join(root, "a/bc/file"), local); got != ClassRead {
		t.Errorf("a deny on a/b must not cover a/bc: %s", got)
	}
	if got := p.Classify(filepath.Join(root, "a/b/file"), local); got != ClassDeny {
		t.Errorf("a/b/file: %s", got)
	}
	if r := p.Covering(filepath.Join(root, "a/bc")); r == nil || r.Path != filepath.Join(root, "a") {
		t.Errorf("Covering(a/bc) = %+v", r)
	}
}

func TestRootRuleCoversEverything(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home")
	p := resolveIn(t, root, &config.Config{Read: entries("/")})
	for _, path := range []string{"/", "/etc/passwd", filepath.Join(root, "home")} {
		if r := p.Covering(path); r == nil || r.Path != "/" {
			t.Errorf("Covering(%q) = %+v", path, r)
		}
	}
	if len(p.Placeholders) != 0 {
		t.Errorf("home and cwd exist under /, so no placeholders: %v", p.Placeholders)
	}
}

func TestRulesSortByDepthThenName(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home", "a/b/c", "a/bb", "a/ba", "z")
	p := resolveIn(t, root, &config.Config{Read: entries(
		filepath.Join(root, "a/b/c"), filepath.Join(root, "z"), filepath.Join(root, "a/bb"),
		filepath.Join(root, "a/ba"), filepath.Join(root, "a"),
	)})
	var got []string
	for _, r := range p.Rules {
		got = append(got, r.Path[len(root):])
	}
	want := []string{"/a", "/z", "/a/ba", "/a/bb", "/a/b/c"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order: %v, want %v", got, want)
	}
}

func TestTiesAcrossSpellings(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home/proj")
	home := filepath.Join(root, "home")
	cfg := &config.Config{
		Write: []config.Entry{{Value: ".", Origin: "f:1"}, {Value: home + "/proj/", Origin: "f:2"}},
		Read:  []config.Entry{{Value: "./proj", Origin: "f:3"}, {Value: "proj", Origin: "f:4"}},
		Deny:  []config.Entry{{Value: "~/", Origin: "f:5"}},
	}
	p, err := Resolve(Input{Config: cfg, Home: home, Cwd: home})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 1 || p.Rules[0].Path != home+"/proj" || p.Rules[0].Access != Read ||
		len(p.Skipped) != 1 || p.Skipped[0].Path != home || p.Skipped[0].Reason != "not inside a grant" {
		t.Errorf("deny beats write on ~ itself, the more specific proj read still applies, and the deny "+
			"on ~ is outside every grant:\n rules %+v\n skipped %+v", p.Rules, p.Skipped)
	}

	cfg.Deny = nil
	p, err = Resolve(Input{Config: cfg, Home: home, Cwd: home})
	if err != nil {
		t.Fatal(err)
	}
	type ro struct {
		path   string
		access Access
		origin string
	}
	var got []ro
	for _, r := range p.Rules {
		got = append(got, ro{r.Path, r.Access, r.Origin})
	}
	want := []ro{{home, Write, "f:1"}, {home + "/proj", Read, "f:3"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rules:\n got  %+v\n want %+v", got, want)
	}
}

func TestDenyInsideDenySkipped(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home/a/b")
	p := resolveIn(t, root, &config.Config{
		Read: entries("~"),
		Deny: entries("~/a", "~/a/b"),
	})
	if len(p.Rules) != 2 || len(p.Skipped) != 1 || p.Skipped[0].Reason != "not inside a grant" {
		t.Errorf("rules %+v skipped %+v", p.Rules, p.Skipped)
	}
}

func TestSymlinks(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home/dotfiles/ssh", "home/dotfiles/claude", "real/dir", "real/secrets")
	if err := os.WriteFile(filepath.Join(root, "real/file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home")
	symlink(t, filepath.Join(root, "real/file"), filepath.Join(home, "file-link"))
	symlink(t, filepath.Join(root, "real/dir"), filepath.Join(root, "hop2"))
	symlink(t, filepath.Join(root, "hop2"), filepath.Join(home, "chain"))
	symlink(t, filepath.Join(root, "real"), filepath.Join(home, "parent"))
	symlink(t, filepath.Join(root, "real/secrets"), filepath.Join(home, ".aws"))
	symlink(t, "dotfiles/ssh", filepath.Join(home, ".ssh"))
	symlink(t, filepath.Join(home, "dotfiles/claude"), filepath.Join(home, ".claude"))
	symlink(t, filepath.Join(root, "nowhere"), filepath.Join(home, "dangling"))
	symlink(t, filepath.Join(home, "loop2"), filepath.Join(home, "loop1"))
	symlink(t, filepath.Join(home, "loop1"), filepath.Join(home, "loop2"))
	symlink(t, filepath.Join(root, "real/dir"), filepath.Join(home, "same-target"))

	p := resolveIn(t, root, &config.Config{
		Read:  entries("~", "~/file-link", "~/chain", "~/parent/dir", "~/dangling", "~/loop1", "~/same-target"),
		Write: entries("~/.claude"),
		Deny:  entries("~/.aws", "~/.ssh"),
	})
	type placed struct {
		path, source string
		dir          bool
		access       Access
	}
	got := map[string]placed{}
	for _, r := range p.Rules {
		w := r.Written
		if w == "" {
			w = r.Path
		}
		got[w[len(root):]] = placed{r.Path[len(root):], r.Source[len(root):], r.Dir, r.Access}
	}
	want := map[string]placed{
		"/home":             {"/home", "/home", true, Read},
		"/home/file-link":   {"/real/file", "/real/file", false, Read},
		"/home/chain":       {"/hop2", "/real/dir", true, Read},
		"/home/same-target": {"/real/dir", "/real/dir", true, Read},
		"/home/.ssh":        {"/home/dotfiles/ssh", "/home/dotfiles/ssh", true, Deny},
		"/home/.claude":     {"/home/dotfiles/claude", "/home/dotfiles/claude", true, Write},
	}
	for w, pl := range want {
		if got[w] != pl {
			t.Errorf("%s: got %+v, want %+v", w, got[w], pl)
		}
	}
	if len(got) != len(want) {
		t.Errorf("rules: %+v", got)
	}

	reasons := map[string]string{}
	for _, s := range p.Skipped {
		reasons[s.Path[len(root):]] = s.Reason
	}
	for path, reason := range map[string]string{
		"/home/dangling": "missing",
		"/home/loop1":    "symlink loop",
		"/real/secrets":  "not inside a grant",
	} {
		if reasons[path] != reason {
			t.Errorf("skipped %s: %q, want %q (all skipped: %v)", path, reasons[path], reason, reasons)
		}
	}
}

func TestSymlinkedHomeKeepsPaths(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "data/u/.ssh", "data/u/proj")
	home := filepath.Join(root, "home")
	symlink(t, filepath.Join(root, "data/u"), home)
	p, err := Resolve(Input{
		Config: &config.Config{Read: entries("~"), Write: entries("~/proj"), Deny: entries("~/.ssh")},
		Home:   home, Cwd: home,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Rules {
		if !strings.HasPrefix(r.Path, home) || r.Written != "" {
			t.Errorf("a symlinked home is bound at its own path, so nothing under it moves: %+v", r)
		}
	}
	if len(p.Rules) != 3 {
		t.Errorf("rules: %+v", p.Rules)
	}
}

func TestUnreadablePathSkipped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	root := t.TempDir()
	mkdirs(t, root, "home", "locked/inner")
	locked := filepath.Join(root, "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	p := resolveIn(t, root, &config.Config{Read: entries(filepath.Join(locked, "inner"))})
	if len(p.Rules) != 0 || len(p.Skipped) != 1 || p.Skipped[0].Reason != "permission denied" {
		t.Errorf("rules %+v skipped %+v", p.Rules, p.Skipped)
	}
}

func TestClassifyFollowsSandboxSymlinks(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home/dotfiles/ssh")
	home := filepath.Join(root, "home")
	symlink(t, "dotfiles/ssh", filepath.Join(home, ".ssh"))
	p := resolveIn(t, root, &config.Config{Read: entries("~"), Deny: entries("~/.ssh")})
	for _, path := range []string{home + "/.ssh/id_ed25519", home + "/dotfiles/ssh/id_ed25519"} {
		if got := p.Classify(path, nil); got != ClassDeny {
			t.Errorf("Classify(%s) = %s, want deny", path, got)
		}
	}
}
