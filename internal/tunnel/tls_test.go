package tunnel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
	"time"
)

// setCertTimings shortens the certificate timing knobs for the duration of a
// test and restores the previous values afterwards.
func setCertTimings(t *testing.T, validity, renewBefore time.Duration) {
	t.Helper()
	oldValidity, oldRenewBefore := serverCertValidity, serverCertRenewBefore
	serverCertValidity, serverCertRenewBefore = validity, renewBefore
	t.Cleanup(func() {
		serverCertValidity, serverCertRenewBefore = oldValidity, oldRenewBefore
	})
}

func parseCertFile(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("no PEM block in %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return cert
}

func TestReuseWhenValid(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey, err := EnsureCA(dir)
	if err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	setCertTimings(t, 48*time.Hour, time.Hour)

	sans := []string{"relay.example", "127.0.0.1"}
	certFile, keyFile, err := EnsureServerCert(dir, caCert, caKey, sans)
	if err != nil {
		t.Fatalf("first EnsureServerCert: %v", err)
	}
	first, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read first cert: %v", err)
	}

	certFile2, keyFile2, err := EnsureServerCert(dir, caCert, caKey, sans)
	if err != nil {
		t.Fatalf("second EnsureServerCert: %v", err)
	}
	if certFile2 != certFile || keyFile2 != keyFile {
		t.Fatalf("paths changed: %q/%q vs %q/%q", certFile2, keyFile2, certFile, keyFile)
	}
	second, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read second cert: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("valid certificate was regenerated")
	}
}

func TestRenewWhenExpiring(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey, err := EnsureCA(dir)
	if err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	setCertTimings(t, time.Hour, 2*time.Hour)

	sans := []string{"relay.example"}
	certFile, _, err := EnsureServerCert(dir, caCert, caKey, sans)
	if err != nil {
		t.Fatalf("first EnsureServerCert: %v", err)
	}
	first, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read first cert: %v", err)
	}

	before := time.Now()
	if _, _, err := EnsureServerCert(dir, caCert, caKey, sans); err != nil {
		t.Fatalf("second EnsureServerCert: %v", err)
	}
	second, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read second cert: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("expiring certificate was not regenerated")
	}
	cert := parseCertFile(t, certFile)
	remaining := cert.NotAfter.Sub(before)
	if remaining < 50*time.Minute || remaining > 70*time.Minute {
		t.Fatalf("remaining validity = %s, want about 1h", remaining)
	}
}

func TestRenewWhenSansChange(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey, err := EnsureCA(dir)
	if err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	setCertTimings(t, 48*time.Hour, time.Hour)

	certFile, _, err := EnsureServerCert(dir, caCert, caKey, []string{"a.example"})
	if err != nil {
		t.Fatalf("first EnsureServerCert: %v", err)
	}
	first, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read first cert: %v", err)
	}

	if _, _, err := EnsureServerCert(dir, caCert, caKey, []string{"b.example"}); err != nil {
		t.Fatalf("second EnsureServerCert: %v", err)
	}
	second, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read second cert: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("certificate was not regenerated after SAN change")
	}
	cert := parseCertFile(t, certFile)
	found := false
	for _, name := range cert.DNSNames {
		if name == "b.example" {
			found = true
		}
	}
	if !found {
		t.Fatalf("new certificate DNSNames = %v, want b.example", cert.DNSNames)
	}
}

func TestRenewWhenKeyMismatch(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey, err := EnsureCA(dir)
	if err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	setCertTimings(t, 48*time.Hour, time.Hour)

	sans := []string{"relay.example"}
	certFile, keyFile, err := EnsureServerCert(dir, caCert, caKey, sans)
	if err != nil {
		t.Fatalf("first EnsureServerCert: %v", err)
	}
	first, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read first cert: %v", err)
	}

	// Replace the private key with an unrelated one: the pair no longer matches
	// and the relay would fail to start if it were reused.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if err := writePEM(keyFile, "PRIVATE KEY", der, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	if _, _, err := EnsureServerCert(dir, caCert, caKey, sans); err != nil {
		t.Fatalf("EnsureServerCert after key mismatch: %v", err)
	}
	second, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read second cert: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("certificate was not reissued after key mismatch")
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		t.Fatalf("reissued pair does not match: %v", err)
	}
}

func TestRenewWhenCorrupt(t *testing.T) {
	dir := t.TempDir()
	caCert, caKey, err := EnsureCA(dir)
	if err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	setCertTimings(t, 48*time.Hour, time.Hour)

	sans := []string{"relay.example"}
	certFile, _, err := EnsureServerCert(dir, caCert, caKey, sans)
	if err != nil {
		t.Fatalf("first EnsureServerCert: %v", err)
	}
	if err := os.WriteFile(certFile, []byte("this is not a certificate"), 0o644); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}

	if _, _, err := EnsureServerCert(dir, caCert, caKey, sans); err != nil {
		t.Fatalf("EnsureServerCert after corruption: %v", err)
	}
	cert := parseCertFile(t, certFile)
	if !certCoversSans(cert, sans) {
		t.Fatalf("regenerated certificate does not cover %v", sans)
	}
}
