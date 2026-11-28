package trust

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/config"
)

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".sbrt", "trusted")
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Check("/p/sbrt.hcl", []byte("a")); st != Unknown {
		t.Errorf("empty store: %v", st)
	}
	s.Approve("/p/sbrt.hcl", []byte("a"))
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode: %v %v", fi.Mode(), err)
	}
	fi, err = os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode: %v %v", fi.Mode(), err)
	}

	s, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Check("/p/sbrt.hcl", []byte("a")); st != Trusted {
		t.Errorf("after reload: %v", st)
	}
	st, old := s.Check("/p/sbrt.hcl", []byte("b"))
	if st != Changed || old != "a" {
		t.Errorf("changed: %v %q", st, old)
	}
	if st, _ := s.Check("/q/sbrt.hcl", []byte("a")); st != Unknown {
		t.Errorf("approval is tied to the path: %v", st)
	}
	if !s.Remove("/p/sbrt.hcl") || s.Remove("/p/sbrt.hcl") {
		t.Error("remove")
	}
}

func TestLoadCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trusted")
	os.WriteFile(path, []byte("{"), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("expected error")
	}
}

func TestSummary(t *testing.T) {
	cfg, err := config.Parse([]byte(`
read  = ["~", "docs", "/etc/x"]
write = [".", "build", "~/.cache"]
deny  = ["~/.ssh", ".env"]
env   = ["TOKEN", "CI=1"]
network {
  allow = ["evil.com"]
  deny  = ["gist.evil.com"]
}
`), "sbrt.hcl")
	if err != nil {
		t.Fatal(err)
	}
	got := Summary(cfg, "/h", "/h/p")
	for _, want := range []string{
		" ! read  /h   (outside the project)",
		" ! read  /etc/x   (outside the project)",
		" ! write /h/.cache   (outside the project)",
		"   read  /h/p/docs\n",
		"   write /h/p\n",
		"   write /h/p/build\n",
		"   deny  /h/.ssh\n",
		"   deny  /h/p/.env\n",
		" ! env   passes TOKEN",
		" ! env   sets CI=1",
		" ! allow evil.com",
		"   deny  gist.evil.com (network)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("summary missing %q:\n%s", want, got)
		}
	}

	empty, _ := config.Parse([]byte(``), "sbrt.hcl")
	if !strings.Contains(Summary(empty, "/h", "/h/p"), "(nothing)") {
		t.Error("empty summary")
	}
}

func TestDiff(t *testing.T) {
	got := Diff("a\nb\nc\n", "a\nx\nc\nd\n")
	want := "    a\n  - b\n  + x\n    c\n  + d\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestAsk(t *testing.T) {
	var out strings.Builder
	for in, want := range map[string]bool{"y\n": true, "YES\n": true, "\n": false, "n\n": false, "": false} {
		if got := Ask(strings.NewReader(in), &out, "ok?"); got != want {
			t.Errorf("Ask(%q) = %v", in, got)
		}
	}
}
