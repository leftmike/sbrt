package policy

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/config"
)

func pinsOf(p *Policy, root string) []string {
	var pins []string
	for _, r := range p.Rules {
		if r.Pin {
			pins = append(pins, strings.TrimPrefix(r.Path, root))
			if r.Access != Write || !r.Dir || r.Source != r.Path {
				pins = append(pins, "BAD:"+r.Path)
			}
		}
	}
	sort.Strings(pins)
	return pins
}

func TestPinCarveOuts(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home/proj/.git/hooks", "home/proj/a/b/c", "home/proj/conf", "home/proj/top", "home/docs/x", "home/inner/deep/ro")
	for _, f := range []string{"home/proj/conf/agent.hcl", "home/proj/a/b/c/secret", "home/proj/top.json"} {
		writeFile(t, filepath.Join(root, f))
	}
	home := filepath.Join(root, "home")
	cfg := &config.Config{
		Read:  entries("~", ".git/hooks", "top.json", "top", "~/docs/x", "~/inner/deep/ro"),
		Write: entries(".", "~/inner"),
		Deny:  entries("a/b/c/secret"),
		File:  filepath.Join(home, "proj/conf/agent.hcl"),
	}
	p, err := Resolve(Input{Config: cfg, Home: home, Cwd: filepath.Join(home, "proj")})
	if err != nil {
		t.Fatal(err)
	}
	got := pinsOf(p, root)
	want := []string{
		"/home/inner/deep",
		"/home/proj/.git",
		"/home/proj/a",
		"/home/proj/a/b",
		"/home/proj/a/b/c",
		"/home/proj/conf",
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("pins:\n got  %v\n want %v\n(none for carve-outs at a grant's root, none under a read grant)", got, want)
	}

	var order []string
	for _, r := range p.Rules {
		order = append(order, r.Path)
	}
	idx := func(path string) int {
		for i, o := range order {
			if o == filepath.Join(root, path) {
				return i
			}
		}
		return -1
	}
	if !(idx("/home/proj") < idx("/home/proj/.git") && idx("/home/proj/.git") < idx("/home/proj/.git/hooks")) {
		t.Errorf("a pin must be mounted after its grant and before the carve-out: %v", order)
	}
}

func TestPinNotDuplicated(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home/proj/.git/hooks")
	home := filepath.Join(root, "home")
	p, err := Resolve(Input{
		Config: &config.Config{Write: entries(".", ".git"), Read: entries(".git/hooks")},
		Home:   home, Cwd: filepath.Join(home, "proj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if pins := pinsOf(p, root); len(pins) != 0 {
		t.Errorf(".git is already its own mount, so it needs no pin: %v", pins)
	}
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}
