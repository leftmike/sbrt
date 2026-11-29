package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"

	"github.com/leftmike/sbrt/policy"
	"github.com/leftmike/sbrt/proxy"
	"github.com/leftmike/sbrt/sandbox"
)

func hostRoots(environ []string) []byte {
	paths := policy.TrustStores
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, "SSL_CERT_FILE="); ok && v != "" {
			paths = []string{v}
			break
		}
	}
	for _, path := range paths {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			return b
		}
	}
	return nil
}

func writeTrust(dir string, ca *proxy.CA, environ []string) (sandbox.TrustFiles, error) {
	t := sandbox.TrustFiles{Cert: filepath.Join(dir, "ca.pem"), Bundle: filepath.Join(dir, "ca-bundle.pem")}
	var bundle bytes.Buffer
	if roots := hostRoots(environ); len(roots) > 0 {
		bundle.Write(roots)
		if roots[len(roots)-1] != '\n' {
			bundle.WriteByte('\n')
		}
	}
	bundle.Write(ca.PEM)
	if err := os.WriteFile(t.Cert, ca.PEM, 0o600); err != nil {
		return t, err
	}
	if err := os.WriteFile(t.Bundle, bundle.Bytes(), 0o600); err != nil {
		return t, err
	}
	return t, nil
}
