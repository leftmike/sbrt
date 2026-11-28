package policy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/leftmike/sbrt/config"
)

func envMap(env []string) map[string]string {
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

func TestEnvSetBeatsPassInEitherOrder(t *testing.T) {
	host := []string{"CI=host"}
	for _, list := range [][]string{{"CI", "CI=set"}, {"CI=set", "CI"}} {
		env, _, err := ResolveEnv(entries(list...), host, "/h")
		if err != nil {
			t.Fatal(err)
		}
		if got := envMap(env)["CI"]; got != "set" {
			t.Errorf("%v: CI=%q, want set", list, got)
		}
	}
}

func TestEnvValuesKeptExactly(t *testing.T) {
	host := []string{"HOSTEMPTY=", "SPACED=a b", "DUP=first", "DUP=second", "NOEQUALS"}
	env, missing, err := ResolveEnv(entries("EMPTY=", "MSG=a b=c\nd", "HOSTEMPTY", "SPACED", "DUP", "NOEQUALS"), host, "/h")
	if err != nil {
		t.Fatal(err)
	}
	got := envMap(env)
	for k, want := range map[string]string{
		"EMPTY": "", "MSG": "a b=c\nd", "HOSTEMPTY": "", "SPACED": "a b", "DUP": "first",
	} {
		if v, ok := got[k]; !ok || v != want {
			t.Errorf("%s = %q (present %v), want %q", k, v, ok, want)
		}
	}
	if _, ok := got["NOEQUALS"]; ok || !reflect.DeepEqual(missing, []string{"NOEQUALS"}) {
		t.Errorf("a host entry without = isn't a variable: env %v, missing %v", env, missing)
	}
}

func TestEnvMissingAndPrefixes(t *testing.T) {
	host := []string{"PATH=/bin", "path=lower", "LC_ALL=C", "HOME=/real", "TMPDIR=/var/tmp", "no_proxy=x"}
	env, missing, err := ResolveEnv(entries("NOPE", "XDG_*", "NOPE", "Path", "LATER"), host, "/h")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(missing, []string{"NOPE", "Path", "LATER"}) {
		t.Errorf("missing: %v (prefixes are never missing, duplicates listed once, names are case-sensitive)", missing)
	}
	if !reflect.DeepEqual(env, []string{"HOME=/h", "TMPDIR=/tmp"}) {
		t.Errorf("env: %v", env)
	}

	env, _, err = ResolveEnv(entries("*"), host, "/h")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"HOME=/h", "LC_ALL=C", "PATH=/bin", "TMPDIR=/tmp", "path=lower"}
	if !reflect.DeepEqual(env, want) {
		t.Errorf("* passes everything except sbrt's own names, sorted:\n got  %v\n want %v", env, want)
	}
}

func TestEnvReservedNames(t *testing.T) {
	names := []string{
		"HOME", "TMPDIR", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
		"NO_PROXY", "no_proxy", "NODE_USE_ENV_PROXY",
	}
	for _, name := range names {
		for _, entry := range []string{name, name + "=x"} {
			_, _, err := ResolveEnv([]config.Entry{{Value: entry, Origin: "f.hcl:7"}}, nil, "/h")
			if err == nil {
				t.Errorf("%q: expected error", entry)
				continue
			}
			if !strings.HasPrefix(err.Error(), "f.hcl:7: ") || !strings.Contains(err.Error(), name+" is set by sbrt") {
				t.Errorf("%q: %v", entry, err)
			}
		}
	}
}

func TestEnvInvalidEntries(t *testing.T) {
	for _, bad := range []string{"", "*X", "A*B*", "A-B", "1X=y", "=", "A B=c", "é=x"} {
		_, _, err := ResolveEnv([]config.Entry{{Value: bad, Origin: "f.hcl:2"}}, nil, "/h")
		if err == nil || !strings.HasPrefix(err.Error(), "f.hcl:2: ") {
			t.Errorf("%q: got %v", bad, err)
		}
	}
	for _, ok := range []string{"_", "_X1", "x", "X_*", "_*"} {
		if _, _, err := ResolveEnv(entries(ok), nil, "/h"); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}

func TestEnvAllProxyNotReserved(t *testing.T) {
	env, _, err := ResolveEnv(entries("ALL_PROXY", "all_proxy=socks5h://x:1080"), []string{"ALL_PROXY=http://h:1"}, "/h")
	if err != nil {
		t.Fatal(err)
	}
	got := envMap(env)
	if got["ALL_PROXY"] != "http://h:1" || got["all_proxy"] != "socks5h://x:1080" {
		t.Errorf("ALL_PROXY and all_proxy are ordinary variables: %v", env)
	}
	env, _, _ = ResolveEnv(entries("ALL*"), []string{"ALL_PROXY=a"}, "/h")
	if envMap(env)["ALL_PROXY"] != "a" {
		t.Errorf("a prefix should pass ALL_PROXY: %v", env)
	}
}
