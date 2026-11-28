package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/config"
)

func entries(vs ...string) []config.Entry {
	var es []config.Entry
	for _, v := range vs {
		es = append(es, config.Entry{Value: v, Origin: "test"})
	}
	return es
}

type tree struct {
	root, home, proj string
}

func newTree(t *testing.T) tree {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	proj := filepath.Join(home, "proj")
	for _, d := range []string{
		proj, filepath.Join(proj, ".git/hooks"), filepath.Join(home, ".ssh"),
		filepath.Join(home, ".sbrt"), filepath.Join(home, "secrets"), filepath.Join(root, "usr"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{
		filepath.Join(proj, ".env"), filepath.Join(home, "secrets/public.pem"),
		filepath.Join(proj, "sbrt.hcl"),
	} {
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return tree{root, home, proj}
}

func (tr tree) resolve(t *testing.T, cfg *config.Config) *Policy {
	t.Helper()
	p, err := Resolve(Input{Config: cfg, Home: tr.home, Cwd: tr.proj})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type ra struct {
	path   string
	access Access
}

func rulesOf(p *Policy, root string) []ra {
	var out []ra
	for _, r := range p.Rules {
		out = append(out, ra{strings.TrimPrefix(r.Path, root), r.Access})
	}
	return out
}

func TestExpandPath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"~", "/h"},
		{"~/", "/h"},
		{"~/a/../b", "/h/b"},
		{"/usr/", "/usr"},
		{".", "/c"},
		{"x/y", "/c/x/y"},
		{"../z", "/z"},
	}
	for _, c := range cases {
		got, err := ExpandPath(c.in, "/h", "/c")
		if err != nil || got != c.want {
			t.Errorf("ExpandPath(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "~bob/x"} {
		if _, err := ExpandPath(bad, "/h", "/c"); err == nil {
			t.Errorf("ExpandPath(%q): expected error", bad)
		}
	}
}

func TestResolveOrderAndSpecificity(t *testing.T) {
	tr := newTree(t)
	cfg := &config.Config{
		Read:  entries(tr.root+"/usr", "~", ".git/hooks", "~/secrets/public.pem"),
		Write: entries("."),
		Deny:  entries("~/.ssh", ".env", "~/secrets", "~/nonexistent"),
	}
	p := tr.resolve(t, cfg)

	got := rulesOf(p, tr.root)
	wantOrder := []ra{
		{"/home", Read},
		{"/usr", Read},
		{"/home/.ssh", Deny},
		{"/home/proj", Write},
		{"/home/secrets", Deny},
		{"/home/proj/.env", Deny},
		{"/home/proj/.git", Write},
		{"/home/secrets/public.pem", Read},
		{"/home/proj/.git/hooks", Read},
	}
	if !reflect.DeepEqual(got, wantOrder) {
		t.Errorf("rules:\n got  %v\n want %v", got, wantOrder)
	}
	if len(p.Skipped) != 1 || p.Skipped[0].Reason != "missing" {
		t.Errorf("skipped: %+v", p.Skipped)
	}
	if len(p.Placeholders) != 0 {
		t.Errorf("home and cwd are granted, no placeholders expected: %v", p.Placeholders)
	}
	for _, r := range p.Rules {
		if r.Path == tr.proj+"/.env" && r.Dir {
			t.Error(".env should be a file")
		}
		if r.Path == tr.home+"/.ssh" && !r.Dir {
			t.Error(".ssh should be a dir")
		}
	}
}

func TestResolveMostRestrictiveOnSamePath(t *testing.T) {
	tr := newTree(t)
	p := tr.resolve(t, &config.Config{
		Write: entries("~", "~/.ssh", "."),
		Read:  entries(".", "~"),
		Deny:  entries("~/.ssh"),
	})
	got := rulesOf(p, tr.root)
	want := []ra{{"/home", Read}, {"/home/.ssh", Deny}, {"/home/proj", Read}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestResolveDenyOutsideGrantSkipped(t *testing.T) {
	tr := newTree(t)
	p := tr.resolve(t, &config.Config{Write: entries("."), Deny: entries("~/.ssh")})
	if len(p.Rules) != 1 {
		t.Errorf("rules: %v", rulesOf(p, tr.root))
	}
	if len(p.Skipped) != 1 || p.Skipped[0].Reason != "not inside a grant" {
		t.Errorf("skipped: %+v", p.Skipped)
	}
}

func TestResolveSymlink(t *testing.T) {
	tr := newTree(t)
	link := filepath.Join(tr.root, "lib")
	if err := os.Symlink(filepath.Join(tr.root, "usr"), link); err != nil {
		t.Fatal(err)
	}
	p := tr.resolve(t, &config.Config{Read: entries(link)})
	r := p.Rules[0]
	if r.Path != link || r.Source != filepath.Join(tr.root, "usr") || !r.Dir {
		t.Errorf("symlink rule: %+v", r)
	}
}

func TestResolvePlaceholders(t *testing.T) {
	tr := newTree(t)
	p := tr.resolve(t, &config.Config{Read: entries(tr.root + "/usr")})
	if !reflect.DeepEqual(p.Placeholders, []string{tr.home, tr.proj}) {
		t.Errorf("placeholders: %v", p.Placeholders)
	}

	p = tr.resolve(t, &config.Config{Read: entries("~"), Deny: entries(".")})
	if len(p.Placeholders) != 0 {
		t.Errorf("denied cwd is an empty dir already: %v", p.Placeholders)
	}

	p = tr.resolve(t, &config.Config{Read: entries(tr.root), Deny: entries("~")})
	if !reflect.DeepEqual(p.Placeholders, []string{tr.proj}) {
		t.Errorf("cwd under a denied home needs a placeholder: %v", p.Placeholders)
	}

	p, err := Resolve(Input{Config: &config.Config{}, Home: tr.home, Cwd: tr.home})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Placeholders, []string{tr.home}) {
		t.Errorf("cwd == home: %v", p.Placeholders)
	}
}

func TestResolveMasks(t *testing.T) {
	tr := newTree(t)
	proj := filepath.Join(tr.proj, "sbrt.hcl")
	global := filepath.Join(tr.home, ".sbrt/sbrt.hcl")
	cfg := &config.Config{Read: entries("~"), Write: entries("."), File: proj}
	p := tr.resolve(t, cfg)
	var got []string
	for _, m := range p.Masks {
		got = append(got, m.Path)
	}
	if !reflect.DeepEqual(got, []string{filepath.Join(tr.home, ".sbrt"), proj}) {
		t.Errorf("masks: %v", got)
	}

	os.WriteFile(global, nil, 0o644)
	p = tr.resolve(t, &config.Config{Read: entries("~"), Write: entries("."), File: global})
	if len(p.Masks) != 1 || p.Masks[0].Path != filepath.Join(tr.home, ".sbrt") {
		t.Errorf("a file inside a masked dir needs no mask of its own: %+v", p.Masks)
	}

	p = tr.resolve(t, &config.Config{Write: entries("."), File: proj})
	if len(p.Masks) != 1 || p.Masks[0].Path != proj || p.Masks[0].Dir {
		t.Errorf("only visible paths are masked: %+v", p.Masks)
	}
}

func TestResolveNetworkErrors(t *testing.T) {
	tr := newTree(t)
	_, err := Resolve(Input{Config: &config.Config{Allow: []config.Entry{{Value: "a..b", Origin: "f.hcl:3"}}},
		Home: tr.home, Cwd: tr.proj})
	if err == nil || !strings.HasPrefix(err.Error(), "f.hcl:3: ") {
		t.Errorf("got %v", err)
	}
}

func TestResolveEnv(t *testing.T) {
	host := []string{"PATH=/bin", "LC_ALL=C", "LC_TIME=x", "SECRET=s", "CI=0", "TERM=xterm", "HOME=/real"}
	env, missing, err := ResolveEnv(entries("PATH", "LC_*", "CI", "CI=1", "NOPE", "X=a=b", "X=last", "GONE", "GONE=set"),
		host, "/h")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CI=1", "GONE=set", "HOME=/h", "LC_ALL=C", "LC_TIME=x", "PATH=/bin", "TMPDIR=/tmp", "X=last"}
	if !reflect.DeepEqual(env, want) {
		t.Errorf("env:\n got  %v\n want %v", env, want)
	}
	if !reflect.DeepEqual(missing, []string{"NOPE"}) {
		t.Errorf("missing: %v", missing)
	}

	env, _, err = ResolveEnv(entries("*"), host, "/h")
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range env {
		if kv == "HOME=/real" {
			t.Error("prefix match must not pass reserved names")
		}
	}

	for _, bad := range []string{"HOME", "HTTPS_PROXY=x", "A*B", "1X", "=x", "A B"} {
		if _, _, err := ResolveEnv(entries(bad), host, "/h"); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestClassify(t *testing.T) {
	p := &Policy{
		Rules: []Rule{
			{Path: "/home/u", Access: Read},
			{Path: "/home/u/.ssh", Access: Deny},
			{Path: "/home/u/proj", Access: Write},
			{Path: "/tmp/shared", Access: Write},
		},
		Masks:        []Rule{{Path: "/home/u/.sbrt", Access: Deny}},
		Placeholders: []string{"/work"},
	}
	local := []string{"/proc", "/dev", "/tmp", "/run/sbrt"}
	cases := map[string]string{
		"/home/u/notes":          ClassRead,
		"/home/u/proj/main.go":   ClassWrite,
		"/home/u/.ssh/id":        ClassDeny,
		"/home/u/.sbrt/sbrt.hcl": ClassSbrt,
		"/etc/shadow":            ClassOutside,
		"/proc/self/status":      ClassSandbox,
		"/tmp/x":                 ClassSandbox,
		"/tmp/shared/y":          ClassWrite,
		"/run/sbrt/sbrt":         ClassSandbox,
		"/work":                  ClassSandbox,
		"/work/file":             ClassOutside,
		"/home/u/proj/../x":      ClassRead,
	}
	for path, want := range cases {
		if got := p.Classify(path, local); got != want {
			t.Errorf("Classify(%q) = %q, want %q", path, got, want)
		}
	}
}
