package config

import (
	"strings"
	"testing"
)

func values(es []Entry) []string {
	var vs []string
	for _, e := range es {
		vs = append(vs, e.Value)
	}
	return vs
}

func eq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestParseFull(t *testing.T) {
	src := `
version = 1
read  = ["/usr", "~"]
write = ["."]
deny  = ["~/.ssh"]
env   = ["PATH", "CI=1"]
network {
  allow = ["github.com:443"]
  deny  = ["gist.github.com"]
}
`
	cfg, err := Parse([]byte(src), "/x/sbrt.hcl")
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		got, want []string
	}{
		{values(cfg.Read), []string{"/usr", "~"}},
		{values(cfg.Write), []string{"."}},
		{values(cfg.Deny), []string{"~/.ssh"}},
		{values(cfg.Env), []string{"PATH", "CI=1"}},
		{values(cfg.Allow), []string{"github.com:443"}},
		{values(cfg.DenyNet), []string{"gist.github.com"}},
		{cfg.Files, []string{"/x/sbrt.hcl"}},
	}
	for i, c := range checks {
		if !eq(c.got, c.want) {
			t.Errorf("check %d: got %v, want %v", i, c.got, c.want)
		}
	}
	if cfg.Read[1].Origin != "/x/sbrt.hcl:3" {
		t.Errorf("origin: got %q", cfg.Read[1].Origin)
	}
}

func TestParseEmpty(t *testing.T) {
	cfg, err := Parse([]byte(""), "e.hcl")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Read)+len(cfg.Write)+len(cfg.Allow) != 0 {
		t.Errorf("expected empty config: %+v", cfg)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		name, src, want string
	}{
		{"unknown attr", `reed = ["/usr"]`, "Unsupported argument"},
		{"unknown block", `net {}`, "Unsupported block type"},
		{"unknown network attr", "network {\n  alow = []\n}", "Unsupported argument"},
		{"newer version", "version = 2\nnewthing = true", "version 2 needs a newer sbrt"},
		{"zero version", `version = 0`, "1 or greater"},
		{"fraction version", `version = 1.5`, "whole number"},
		{"string version", `version = "1"`, "whole number"},
		{"not a list", `read = "/usr"`, "list of strings"},
		{"non-string", `read = [1]`, "must be strings"},
		{"variable", `read = [env.HOME]`, "Variables not allowed"},
		{"interpolation", `read = ["${home}/x"]`, "Variables not allowed"},
		{"function", `read = [upper("x")]`, "Function calls not allowed"},
		{"duplicate network", "network {}\nnetwork {}", "duplicate network block"},
		{"syntax", `read = [`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.src), "t.hcl")
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %q, want substring %q", err, c.want)
			}
			if !strings.Contains(err.Error(), "t.hcl") {
				t.Errorf("error should name the file: %q", err)
			}
		})
	}
}

func TestMerge(t *testing.T) {
	a := &Config{Read: []Entry{{Value: "/a"}}, Files: []string{"a"}}
	b := &Config{Read: []Entry{{Value: "/b"}}, Env: []Entry{{Value: "X"}}, Files: []string{"b"}}
	a.Merge(b)
	if !eq(values(a.Read), []string{"/a", "/b"}) || !eq(a.Files, []string{"a", "b"}) ||
		len(a.Env) != 1 {
		t.Errorf("bad merge: %+v", a)
	}
}

func TestInitTemplate(t *testing.T) {
	present := map[string]bool{"/usr": true, "/lib64": true, "/etc/ssl": true}
	src := InitTemplate("linux", func(p string) bool { return present[p] })

	cfg, err := Parse([]byte(src), "init.hcl")
	if err != nil {
		t.Fatalf("template does not parse: %v\n%s", err, src)
	}
	if !eq(values(cfg.Read), []string{"/usr", "/lib64", "/etc/ssl", "~"}) {
		t.Errorf("read: %v", values(cfg.Read))
	}
	if !eq(values(cfg.Write), []string{"."}) {
		t.Errorf("write: %v", values(cfg.Write))
	}
	if !eq(values(cfg.Deny), homeSecrets) {
		t.Errorf("deny: %v", values(cfg.Deny))
	}
	if !eq(values(cfg.Env), baseEnv) {
		t.Errorf("env: %v", values(cfg.Env))
	}
	if len(cfg.Allow) != 0 || len(cfg.DenyNet) != 0 {
		t.Errorf("network should be empty")
	}
	if !strings.Contains(src, "version = 1") {
		t.Errorf("template should set version explicitly")
	}
}
