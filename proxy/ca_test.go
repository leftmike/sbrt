package proxy

import (
	"crypto/x509"
	"testing"
	"time"
)

func verifyLeaf(t *testing.T, ca *CA, host string) error {
	t.Helper()
	leaf, err := ca.Leaf(host)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	_, err = leaf.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, CurrentTime: ca.Now()})
	return err
}

func TestCANameConstraints(t *testing.T) {
	ca, err := NewCA(patterns(t, "api.anthropic.com:443", "*.github.com", "10.1.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Cert.IsCA || !ca.Cert.MaxPathLenZero || !ca.Cert.PermittedDNSDomainsCritical {
		t.Errorf("CA flags: IsCA %v MaxPathLenZero %v critical %v", ca.Cert.IsCA, ca.Cert.MaxPathLenZero,
			ca.Cert.PermittedDNSDomainsCritical)
	}
	for _, host := range []string{"api.anthropic.com", "API.Anthropic.com.", "github.com", "raw.github.com", "10.1.2.3"} {
		if err := verifyLeaf(t, ca, host); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	for _, host := range []string{"anthropic.com", "evil.com", "github.com.evil.com", "10.2.0.1", "127.0.0.1"} {
		if err := verifyLeaf(t, ca, host); err == nil {
			t.Errorf("%s verified, but the CA shouldn't cover it", host)
		}
	}
}

func TestCAKindsShutOff(t *testing.T) {
	ca, err := NewCA(patterns(t, "example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyLeaf(t, ca, "93.184.215.14"); err == nil {
		t.Error("IP leaf verified with only hostname allow entries")
	}

	ca, err = NewCA(patterns(t, "192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyLeaf(t, ca, "example.com"); err == nil {
		t.Error("DNS leaf verified with only IP allow entries")
	}
	if err := verifyLeaf(t, ca, "192.0.2.10"); err != nil {
		t.Error(err)
	}

	ca, err = NewCA(patterns(t, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyLeaf(t, ca, "anything.example"); err != nil {
		t.Errorf("* allows any name: %v", err)
	}
}

func TestCALeafCache(t *testing.T) {
	ca, err := NewCA(patterns(t, "example.com"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca.Now = func() time.Time { return now }
	a, _ := ca.Leaf("example.com")
	b, _ := ca.Leaf("EXAMPLE.com")
	if a != b {
		t.Error("leaf not cached")
	}
	if a.Leaf.Subject.CommonName != "" {
		t.Error("OpenSSL checks a CN against DNS name constraints, so leaves must not have one")
	}
	if len(a.Certificate) != 2 || a.Leaf.NotAfter.After(ca.Cert.NotAfter) {
		t.Errorf("chain %d certs, leaf expires %v", len(a.Certificate), a.Leaf.NotAfter)
	}

	now = now.Add(leafLifetime - 30*time.Minute)
	c, _ := ca.Leaf("example.com")
	if c == a {
		t.Error("leaf near expiry was reused")
	}
	if err := verifyLeaf(t, ca, "example.com"); err != nil {
		t.Errorf("fresh leaf: %v", err)
	}

	now = ca.Cert.NotAfter.Add(-2 * time.Hour)
	d, _ := ca.Leaf("example.com")
	if d.Leaf.NotAfter.After(ca.Cert.NotAfter) {
		t.Error("leaf outlives the CA")
	}
}
