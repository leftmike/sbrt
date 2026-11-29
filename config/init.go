package config

import (
	"fmt"
	"strings"
)

var systemCandidates = map[string][]string{
	"linux": {
		"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64",
		"/etc/alternatives", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
		"/etc/ssl", "/etc/ca-certificates", "/etc/pki",
		"/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/localtime", "/etc/hosts",
	},
}

var homeSecrets = []string{
	"~/.ssh", "~/.gnupg", "~/.aws", "~/.config/gcloud", "~/.kube", "~/.docker",
	"~/.netrc", "~/.git-credentials", "~/.config/gh", "~/.password-store",
	"~/.local/share/keyrings", "~/.mozilla", "~/.config/google-chrome", "~/.config/chromium",
}

var baseEnv = []string{
	"PATH", "TERM", "COLORTERM", "LANG", "LC_*", "TZ", "USER", "LOGNAME", "SHELL",
}

func InitTemplate(goos string, exists func(string) bool) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	w("# sbrt configuration. Nothing is granted unless it is listed here.\n")
	w("version = 1\n\n")

	w("read = [\n")
	w("  # system\n")
	for _, p := range systemCandidates[goos] {
		if exists(p) {
			w("  %q,\n", p)
		}
	}
	w("  # home, read-only. Secrets under ~ not listed in deny are readable;\n")
	w("  # for tighter limits, remove \"~\" and list only the paths tools need.\n")
	w("  \"~\",\n")
	w("]\n\n")

	w("write = [\n")
	w("  \".\",\n")
	w("]\n\n")

	w("deny = [\n")
	w("  # secrets under home\n")
	for _, p := range homeSecrets {
		w("  %q,\n", p)
	}
	w("]\n\n")

	w("env = [\n")
	for _, e := range baseEnv {
		w("  %q,\n", e)
	}
	w("]\n\n")

	w("network {\n")
	w("  allow = [\n")
	w("    # \"api.anthropic.com:443\",\n")
	w("    # \"*.github.com\",\n")
	w("  ]\n")
	w("  deny = [\n")
	w("    # \"gist.github.com\",\n")
	w("  ]\n")
	w("  # With --log-net, tunnel these without decrypting (certificate pinning, client certificates).\n")
	w("  passthrough = [\n")
	w("    # \"*.pinned.example.com\",\n")
	w("  ]\n")
	w("}\n")
	return b.String()
}
