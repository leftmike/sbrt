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
  passthrough = ["pinned.example.com"]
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
		{values(cfg.Passthrough), []string{"pinned.example.com"}},
	}
	for i, c := range checks {
		if !eq(c.got, c.want) {
			t.Errorf("check %d: got %v, want %v", i, c.got, c.want)
		}
	}
	if cfg.File != "/x/sbrt.hcl" {
		t.Errorf("file: got %q", cfg.File)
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

func TestAdd(t *testing.T) {
	a := &Config{Read: []Entry{{Value: "/a"}}, File: "a"}
	b := &Config{Read: []Entry{{Value: "/b"}}, Env: []Entry{{Value: "X"}}}
	a.Add(b)
	if !eq(values(a.Read), []string{"/a", "/b"}) || a.File != "a" || len(a.Env) != 1 {
		t.Errorf("bad add: %+v", a)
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
	if !eq(values(cfg.Write), append([]string{"."}, devCaches...)) {
		t.Errorf("write: %v", values(cfg.Write))
	}
	if !eq(values(cfg.Deny), homeSecrets) {
		t.Errorf("deny: %v", values(cfg.Deny))
	}
	if !eq(values(cfg.Env), baseEnv) {
		t.Errorf("env: %v", values(cfg.Env))
	}
	if !eq(values(cfg.Allow), devHosts) {
		t.Errorf("allow: %v", values(cfg.Allow))
	}
	if len(cfg.DenyNet) != 0 || len(cfg.Passthrough) != 0 {
		t.Errorf("network deny and passthrough should be empty")
	}
	if !strings.Contains(src, "passthrough = [") {
		t.Errorf("template should show passthrough")
	}
	if !strings.Contains(src, "version = 1") {
		t.Errorf("template should set version explicitly")
	}
}

func TestInitTemplateNothingExists(t *testing.T) {
	src := InitTemplate("linux", func(string) bool { return false })
	cfg, err := Parse([]byte(src), "init.hcl")
	if err != nil {
		t.Fatalf("template does not parse: %v\n%s", err, src)
	}
	if !eq(values(cfg.Read), []string{"~"}) {
		t.Errorf("read should hold only ~ when no system path exists: %v", values(cfg.Read))
	}
	if !eq(values(cfg.Deny), homeSecrets) {
		t.Errorf("the secret deny list must be written even for missing paths: %v", values(cfg.Deny))
	}
	if !strings.Contains(src, `remove "~"`) {
		t.Errorf("template should say how to drop the home grant:\n%s", src)
	}
}

func TestInitTemplateOnlyCandidates(t *testing.T) {
	src := InitTemplate("linux", func(string) bool { return true })
	cfg, err := Parse([]byte(src), "init.hcl")
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]string{}, systemCandidates["linux"]...), "~")
	if !eq(values(cfg.Read), want) {
		t.Errorf("read: %v, want %v", values(cfg.Read), want)
	}

	src = InitTemplate("plan9", func(string) bool { return true })
	cfg, err = Parse([]byte(src), "init.hcl")
	if err != nil {
		t.Fatalf("template for an OS without candidates does not parse: %v", err)
	}
	if !eq(values(cfg.Read), []string{"~"}) {
		t.Errorf("an OS without candidates gets no system paths: %v", values(cfg.Read))
	}
}
