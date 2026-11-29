package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/leftmike/sbrt/config"
)

var reservedEnv = map[string]bool{
	"HOME":               true,
	"TMPDIR":             true,
	"HTTP_PROXY":         true,
	"HTTPS_PROXY":        true,
	"http_proxy":         true,
	"https_proxy":        true,
	"NO_PROXY":           true,
	"no_proxy":           true,
	"NODE_USE_ENV_PROXY": true,
}

func validEnvName(s string, allowEmpty bool) bool {
	if s == "" {
		return allowEmpty
	}
	for i, c := range s {
		if !(c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func ResolveEnv(entries []config.Entry, environ []string, home string) ([]string, []string, error) {
	return resolveEnv(entries, environ, home, nil)
}

func resolveEnv(entries []config.Entry, environ []string, home string, extra map[string]bool) ([]string, []string, error) {
	reserved := func(name string) bool { return reservedEnv[name] || extra[name] }
	host := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			if _, dup := host[k]; !dup {
				host[k] = v
			}
		}
	}

	vars := map[string]string{}
	set := map[string]string{}
	var missing []string
	missingSeen := map[string]bool{}

	for _, e := range entries {
		v := e.Value
		if name, val, ok := strings.Cut(v, "="); ok {
			if !validEnvName(name, false) {
				return nil, nil, fmt.Errorf("%s: invalid env entry %q", e.Origin, v)
			}
			if reserved(name) {
				return nil, nil, fmt.Errorf("%s: %s is set by sbrt and can't be listed in env", e.Origin, name)
			}
			set[name] = val
		} else if prefix, ok := strings.CutSuffix(v, "*"); ok {
			if !validEnvName(prefix, true) {
				return nil, nil, fmt.Errorf("%s: invalid env entry %q; * is only allowed at the end", e.Origin, v)
			}
			for k, hv := range host {
				if strings.HasPrefix(k, prefix) && !reserved(k) {
					vars[k] = hv
				}
			}
		} else {
			if !validEnvName(v, false) {
				return nil, nil, fmt.Errorf("%s: invalid env entry %q", e.Origin, v)
			}
			if reserved(v) {
				return nil, nil, fmt.Errorf("%s: %s is set by sbrt and can't be listed in env", e.Origin, v)
			}
			if hv, ok := host[v]; ok {
				vars[v] = hv
			} else if !missingSeen[v] {
				missingSeen[v] = true
				missing = append(missing, v)
			}
		}
	}

	for k, v := range set {
		vars[k] = v
	}
	kept := missing[:0]
	for _, m := range missing {
		if _, ok := set[m]; !ok {
			kept = append(kept, m)
		}
	}
	missing = kept
	vars["HOME"] = home
	vars["TMPDIR"] = "/tmp"

	env := make([]string, 0, len(vars))
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	return env, missing, nil
}
