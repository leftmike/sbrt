package policy

import (
	"strings"
	"testing"

	"github.com/leftmike/sbrt/config"
)

func TestExpandPathMore(t *testing.T) {
	cases := []struct{ in, home, want string }{
		{"//usr//bin/", "/h", "/usr/bin"},
		{"./a/./b/", "/h", "/c/a/b"},
		{"~//x", "/h", "/h/x"},
		{"~/../x", "/h", "/x"},
		{"a/../../..", "/h", "/"},
		{"~", "/h/", "/h"},
		{"~/x", "/h/", "/h/x"},
	}
	for _, c := range cases {
		got, err := ExpandPath(c.in, c.home, "/c")
		if err != nil || got != c.want {
			t.Errorf("ExpandPath(%q, home %q) = %q, %v; want %q", c.in, c.home, got, err, c.want)
		}
	}
	for _, bad := range []string{"~bob", "~x/../y"} {
		if got, err := ExpandPath(bad, "/h", "/c"); err == nil {
			t.Errorf("ExpandPath(%q): expected error, got %q", bad, got)
		}
	}
}

func TestResolvePathErrorOrigin(t *testing.T) {
	tr := newTree(t)
	_, err := Resolve(Input{Config: &config.Config{Write: []config.Entry{{Value: "~bob/x", Origin: "f.hcl:4"}}},
		Home: tr.home, Cwd: tr.proj})
	if err == nil || !strings.HasPrefix(err.Error(), "f.hcl:4: ") || !strings.Contains(err.Error(), "~bob/x") {
		t.Errorf("got %v", err)
	}
}
