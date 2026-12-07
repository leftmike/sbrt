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
	"EDITOR", "VISUAL", "PAGER", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
	"GOPATH", "GOROOT", "GOFLAGS", "GOPROXY", "GOPRIVATE", "GOTOOLCHAIN",
	"CARGO_HOME", "RUSTUP_HOME", "NVM_DIR", "PYENV_ROOT", "VIRTUAL_ENV", "JAVA_HOME",
}

var devCaches = []string{
	"~/.cache", "~/go", "~/.cargo/registry", "~/.cargo/git", "~/.npm",
	"~/.local/share/pnpm", "~/.yarn", "~/.m2", "~/.gradle", "~/.gem", "~/.bundle",
}

var devHosts = []string{
	"github.com:443", "*.github.com:443", "*.githubusercontent.com:443",
	"gitlab.com:443", "bitbucket.org:443",
	"proxy.golang.org:443", "sum.golang.org:443", "storage.googleapis.com:443",
	"registry.npmjs.org:443", "registry.yarnpkg.com:443",
	"pypi.org:443", "files.pythonhosted.org:443",
	"crates.io:443", "index.crates.io:443", "static.crates.io:443", "static.rust-lang.org:443",
	"rubygems.org:443", "index.rubygems.org:443",
	"repo.maven.apache.org:443", "repo1.maven.org:443", "plugins.gradle.org:443", "services.gradle.org:443",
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
	w("  # build and package caches; missing paths are skipped\n")
	for _, p := range devCaches {
		w("  %q,\n", p)
	}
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
	w("  # Code hosts and package registries. \"*\" allows every host.\n")
	w("  allow = [\n")
	for _, h := range devHosts {
		w("    %q,\n", h)
	}
	w("  ]\n")
	w("  deny = [\n")
	w("    # \"gist.github.com\",\n")
	w("  ]\n")
	w("  # Tunnel these without decrypting (certificate pinning, client certificates).\n")
	w("  passthrough = [\n")
	w("    # \"*.pinned.example.com\",\n")
	w("  ]\n")
	w("}\n")
	return b.String()
}
