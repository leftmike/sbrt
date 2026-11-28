package config

import (
	"strconv"
	"strings"
	"testing"
)

func TestParseMoreErrors(t *testing.T) {
	cases := []struct {
		name, src, want string
	}{
		{"negative version", `version = -1`, "1 or greater"},
		{"null version", `version = null`, "whole number"},
		{"huge version", `version = 1e30`, "t.hcl: version 1000000000000000000000000000000 needs a newer sbrt"},
		{"huge negative version", `version = -1e30`, "1 or greater"},
		{"bool version", `version = true`, "whole number"},
		{"labelled network block", `network "x" {}`, "Extraneous label"},
		{"attribute twice", "read = []\nread = []", "Attribute redefined"},
		{"null entry", `read = [null]`, "must be strings"},
		{"nested list", `read = [["/usr"]]`, "must be strings"},
		{"object", `read = {a = "/usr"}`, "list of strings"},
		{"version inside network", "network {\n  version = 1\n}", "Unsupported argument"},
		{"unknown attr with version 1", "version = 1\nreed = []", "Unsupported argument"},
		{"network as attribute", `network = []`, "Unsupported argument"},
		{"conditional with variable", `read = [x ? "/a" : "/b"]`, "Variables not allowed"},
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
		})
	}
}

func TestParseErrorLine(t *testing.T) {
	cases := []struct {
		src, want string
	}{
		{"version = 1\n\nreed = []", "t.hcl:3,"},
		{"read = [\n  \"/usr\",\n  2,\n]", "t.hcl:3,"},
		{"network {\n  allow = []\n  alow = []\n}", "t.hcl:3,"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.src), "t.hcl")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.src, err, c.want)
		}
	}
}

func TestParseVersion(t *testing.T) {
	for _, src := range []string{``, `write = ["."]`, `version = 1`, `version = 1.0`, "# v\nversion = 1 # one\n"} {
		if _, err := Parse([]byte(src), "t.hcl"); err != nil {
			t.Errorf("%q: %v", src, err)
		}
	}
}

func TestParseLiterals(t *testing.T) {
	src := strings.Join([]string{
		`# hash comment`,
		`// slash comment`,
		`/* block`,
		`   comment */`,
		`read = [`,
		`  "/usr",  # trailing comment`,
		`  "$${HOME}/x",`,
		`  "tab\there",`,
		`  "café",`,
		`]`,
		`write = []`,
		`env = ["A=b=c",]`,
		`network {`,
		`  allow = []`,
		`}`,
	}, "\n")
	cfg, err := Parse([]byte(src), "/x/t.hcl")
	if err != nil {
		t.Fatal(err)
	}
	if !eq(values(cfg.Read), []string{"/usr", "${HOME}/x", "tab\there", "café"}) {
		t.Errorf("read: %q", values(cfg.Read))
	}
	if len(cfg.Write) != 0 || len(cfg.Allow) != 0 {
		t.Errorf("empty lists should stay empty: %+v", cfg)
	}
	if !eq(values(cfg.Env), []string{"A=b=c"}) {
		t.Errorf("env: %q", values(cfg.Env))
	}
	for i, line := range []int{6, 7, 8, 9} {
		if want := "/x/t.hcl:" + strconv.Itoa(line); cfg.Read[i].Origin != want {
			t.Errorf("read[%d] origin %q, want %q", i, cfg.Read[i].Origin, want)
		}
	}
}
