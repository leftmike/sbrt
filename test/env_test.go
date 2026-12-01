//go:build linux

package test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/sandbox"
)

func TestSandboxEnvExact(t *testing.T) {
	se := newSandboxEnv(t)
	se.env = append(se.env,
		"TERM=xterm", "LC_ALL=C", "LC_TIME=en_DK", "LCX=no", "EMPTY=",
		"LD_PRELOAD=/evil.so", "SSH_AUTH_SOCK=/agent", "AWS_SECRET_ACCESS_KEY=secret",
		"HTTPS_PROXY=http://evil:1", "NO_PROXY=*", "TMPDIR=/var/tmp", "OVERRIDE=host")

	global, err := os.ReadFile(filepath.Join(se.home, ".sbrt", "sbrt.hcl"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(se.home, "env.hcl")
	se.write(t, cfg, regexp.MustCompile(`(?s)env = \[.*?\]`).ReplaceAllLiteralString(string(global),
		`env = ["PATH", "TERM", "LC_*", "OVERRIDE", "FILESET=f", "EQ=a=b c", "TERM=file"]`))

	flags := []string{"--config", cfg, "-e", "PASSME", "-e", "EMPTY", "-e", "MISSING",
		"-e", "OVERRIDE=flag", "-e", "NL=one\ntwo", "-e", "TERM=dumb"}
	want := map[string]string{
		"HOME":     se.home,
		"PATH":     os.Getenv("PATH"),
		"TMPDIR":   "/tmp",
		"PWD":      se.proj,
		"TERM":     "dumb",
		"LC_ALL":   "C",
		"LC_TIME":  "en_DK",
		"PASSME":   "p",
		"EMPTY":    "",
		"OVERRIDE": "flag",
		"FILESET":  "f",
		"EQ":       "a=b c",
		"NL":       "one\ntwo",
	}

	t.Run("no network", func(t *testing.T) {
		compareEnv(t, se, flags, want)
	})

	t.Run("proxy and trace", func(t *testing.T) {
		withProxy := map[string]string{}
		for k, v := range want {
			withProxy[k] = v
		}
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			withProxy[k] = "http://127.0.0.1:3128"
		}
		withProxy["NO_PROXY"] = "localhost,127.0.0.1,::1"
		withProxy["no_proxy"] = "localhost,127.0.0.1,::1"
		withProxy["NODE_USE_ENV_PROXY"] = "1"
		for _, kv := range sandbox.TrustEnv() {
			k, v, _ := strings.Cut(kv, "=")
			withProxy[k] = v
		}
		compareEnv(t, se, append(flags, "-a", "example.com:443"), withProxy)
	})
}

func compareEnv(t *testing.T, se *sandboxEnv, flags []string, want map[string]string) {
	t.Helper()
	cmd := se.command(append(flags, "--", "env", "-0")...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
	got := map[string]string{}
	for _, kv := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	var names []string
	for k := range got {
		names = append(names, k)
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		g, inGot := got[k]
		w, inWant := want[k]
		switch {
		case !inWant:
			t.Errorf("%s=%q leaked into the sandbox", k, g)
		case !inGot:
			t.Errorf("%s is missing, want %q", k, w)
		case g != w:
			t.Errorf("%s=%q, want %q", k, g, w)
		}
	}
}
