package policy

import (
	"os"
	"path/filepath"
	"strings"
)

var TrustStores = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

var CABundleEnv = []string{
	"SSL_CERT_FILE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "REQUESTS_CA_BUNDLE", "PIP_CERT", "AWS_CA_BUNDLE",
}

var CACertEnv = []string{"NODE_EXTRA_CA_CERTS"}

func inspectEnv() map[string]bool {
	m := map[string]bool{}
	for _, n := range append(append([]string{}, CABundleEnv...), CACertEnv...) {
		m[n] = true
	}
	return m
}

// trustDests lists where the TrustStores appear inside the sandbox, following
// symlinks, so the CA bundle can be bound over each one.
func (p *Policy) trustDests() []string {
	var dests []string
	seen := map[string]bool{}
	for _, path := range TrustStores {
		dest, err := SandboxPath(path, p.Rules)
		if err != nil || seen[dest] {
			continue
		}
		r := nearest(p.Rules, dest)
		if r == nil || r.Access == Deny {
			continue
		}
		host := filepath.Join(r.Source, strings.TrimPrefix(dest, r.Path))
		if fi, err := os.Stat(host); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		seen[dest] = true
		dests = append(dests, dest)
	}
	return dests
}
