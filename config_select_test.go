package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/policy"
	"github.com/leftmike/sbrt/sandbox"
)

func runPolicy(t *testing.T, ta *testApp, args ...string) *policy.Policy {
	t.Helper()
	fake := &fakeSandbox{}
	ta.sandbox = func() (sandbox.Sandbox, error) { return fake, nil }
	ta.errOut.Reset()
	if code := ta.main(append(args, "--", "true")); code != 0 {
		t.Fatalf("%v: exit %d: %s", args, code, ta.errOut)
	}
	return fake.policy
}

func ruleMap(p *policy.Policy) map[string]policy.Access {
	m := map[string]policy.Access{}
	for _, r := range p.Rules {
		m[r.Path] = r.Access
	}
	return m
}

func TestConfigOnlyChosenFileIsRead(t *testing.T) {
	ta := newTestApp(t)
	global := filepath.Join(ta.home, ".sbrt", "sbrt.hcl")
	extra := filepath.Join(ta.proj, "agent.hcl")
	ta.write(t, global, "this is { not hcl")
	ta.write(t, filepath.Join(ta.proj, "sbrt.hcl"), "neither is this [")
	ta.write(t, extra, `write = ["."]`)

	p := runPolicy(t, ta, "--config", extra)
	if got := ruleMap(p); len(got) != 1 || got[ta.proj] != policy.Write {
		t.Errorf("rules: %v", got)
	}

	ta.errOut.Reset()
	if code := ta.main([]string{"--", "true"}); code != exitSetup || !strings.Contains(ta.errOut.String(), global) {
		t.Errorf("a broken global config is an error naming it: exit %d: %s", code, ta.errOut)
	}
}

func TestConfigFlagSpellings(t *testing.T) {
	ta := newTestApp(t)
	ta.write(t, filepath.Join(ta.proj, "agent.hcl"), `write = ["."]`)
	ta.write(t, filepath.Join(ta.proj, "sub", "other.hcl"), `read = ["."]`)

	for _, args := range [][]string{
		{"-c", "agent.hcl"},
		{"--config", "agent.hcl"},
		{"--config=agent.hcl"},
		{"-c=" + filepath.Join(ta.proj, "agent.hcl")},
	} {
		p := runPolicy(t, ta, args...)
		if got := ruleMap(p); got[ta.proj] != policy.Write {
			t.Errorf("%v: rules %v", args, got)
		}
	}

	for _, args := range [][]string{
		{"-c", "agent.hcl", "--config", "sub/other.hcl"},
		{"--config=agent.hcl", "-c", "agent.hcl"},
	} {
		ta.errOut.Reset()
		if code := ta.main(append(args, "--", "true")); code != exitSetup ||
			!strings.Contains(ta.errOut.String(), "only one config file") {
			t.Errorf("%v: exit %d: %s", args, code, ta.errOut)
		}
	}

	ta.errOut.Reset()
	if code := ta.main([]string{"-c", "sub", "--", "true"}); code != exitSetup ||
		!strings.Contains(ta.errOut.String(), filepath.Join(ta.proj, "sub")) {
		t.Errorf("a directory as --config: exit %d: %s", code, ta.errOut)
	}
}

func TestConfigFlagsCombineWithFile(t *testing.T) {
	ta := newTestApp(t)
	ta.write(t, filepath.Join(ta.proj, "src", "x"), "")
	ta.write(t, filepath.Join(ta.proj, "docs", "x"), "")
	extra := filepath.Join(ta.proj, "agent.hcl")
	ta.write(t, extra, `read = ["~"]
write = [".", "docs"]
env = ["CI=file"]
network {
  allow = ["*.example.com"]
}`)

	p := runPolicy(t, ta, "-c", extra, "-d", "src", "-r", "docs", "-a", "api.other.org:443", "-x", "bad.example.com", "-e", "X=1")
	got := ruleMap(p)
	want := map[string]policy.Access{
		ta.home:                        policy.Read,
		ta.proj:                        policy.Write,
		filepath.Join(ta.proj, "src"):  policy.Deny,
		filepath.Join(ta.proj, "docs"): policy.Read,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("rules:\n got  %v\n want %v", got, want)
	}

	var allow, deny []string
	for _, a := range p.Allow {
		allow = append(allow, a.Raw)
	}
	for _, d := range p.Deny {
		deny = append(deny, d.Raw)
	}
	if fmt.Sprint(allow) != "[*.example.com api.other.org:443]" || fmt.Sprint(deny) != "[bad.example.com]" {
		t.Errorf("network: allow %v deny %v", allow, deny)
	}
	env := strings.Join(p.Env, " ")
	if !strings.Contains(env, "CI=file") || !strings.Contains(env, "X=1") {
		t.Errorf("env: %v", p.Env)
	}

	var masks []string
	for _, m := range p.Masks {
		masks = append(masks, m.Path)
	}
	if fmt.Sprint(masks) != fmt.Sprint([]string{filepath.Join(ta.home, ".sbrt"), extra}) {
		t.Errorf("~/.sbrt (always created) and the chosen file should be masked, nothing else: %v", masks)
	}
}
