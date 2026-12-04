package tunnel

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// serverCertValidity is the lifetime of a newly issued server certificate.
// serverCertRenewBefore is how much remaining lifetime triggers a re-issue.
// Both are variables so tests can shorten them.
var (
	serverCertValidity    = 365 * 24 * time.Hour
	serverCertRenewBefore = 30 * 24 * time.Hour
)

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func writePEM(path, typ string, der []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: typ, Bytes: der})
}

// EnsureCA creates a self-signed CA in dir if it does not exist yet.
func EnsureCA(dir string) (certFile, keyFile string, err error) {
	certFile = filepath.Join(dir, "ca.pem")
	keyFile = filepath.Join(dir, "ca.key")
	if fileExists(certFile) && fileExists(keyFile) {
		return certFile, keyFile, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ssh-relay CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return "", "", err
	}
	if err := writePEM(certFile, "CERTIFICATE", der, 0o644); err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	if err := writePEM(keyFile, "PRIVATE KEY", keyDER, 0o600); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

// certCoversSans reports whether cert carries every SAN in sans.
func certCoversSans(cert *x509.Certificate, sans []string) bool {
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			found := false
			for _, have := range cert.IPAddresses {
				if have.Equal(ip) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
			continue
		}
		found := false
		for _, have := range cert.DNSNames {
			if have == s {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// serverCertUsable reports whether the existing certificate can be reused.
// The returned reason is used for logging only.
func serverCertUsable(certFile, keyFile string, sans []string) (bool, string) {
	// A mismatched key/certificate pair would make the relay fail to start, so
	// reissue instead of reusing a broken pair.
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return false, "key does not match certificate: " + err.Error()
	}
	data, err := os.ReadFile(certFile)
	if err != nil {
		return false, "cannot read certificate: " + err.Error()
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return false, "cannot parse certificate PEM"
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, "cannot parse certificate: " + err.Error()
	}
	remaining := time.Until(cert.NotAfter)
	if remaining <= serverCertRenewBefore {
		return false, fmt.Sprintf("expires in %s", remaining.Round(time.Minute))
	}
	if !certCoversSans(cert, sans) {
		return false, "SAN set changed"
	}
	return true, fmt.Sprintf("expires in %s", remaining.Round(time.Minute))
}

// EnsureServerCert creates the relay server certificate signed by the CA.
// An existing certificate is reused only while it is unexpired, outside the
// renewal window, and covers every requested SAN.
func EnsureServerCert(dir, caCertFile, caKeyFile string, sans []string) (certFile, keyFile string, err error) {
	certFile = filepath.Join(dir, "server.pem")
	keyFile = filepath.Join(dir, "server.key")
	if fileExists(certFile) && fileExists(keyFile) {
		ok, reason := serverCertUsable(certFile, keyFile, sans)
		if ok {
			log.Printf("tunnel: reusing server certificate %s (%s)", certFile, reason)
			return certFile, keyFile, nil
		}
		log.Printf("tunnel: renewing server certificate %s (%s)", certFile, reason)
	}
	caPEM, err := os.ReadFile(caCertFile)
	if err != nil {
		return "", "", err
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return "", "", errors.New("cannot parse CA certificate")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", err
	}
	caKeyPEM, err := os.ReadFile(caKeyFile)
	if err != nil {
		return "", "", err
	}
	keyBlock, _ := pem.Decode(caKeyPEM)
	if keyBlock == nil {
		return "", "", errors.New("cannot parse CA key")
	}
	caKeyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return "", "", err
	}
	caKey, ok := caKeyAny.(ed25519.PrivateKey)
	if !ok {
		return "", "", errors.New("CA key is not ed25519")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "ssh-relay server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(serverCertValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return "", "", err
	}
	if err := writePEM(certFile, "CERTIFICATE", der, 0o644); err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	if err := writePEM(keyFile, "PRIVATE KEY", keyDER, 0o600); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

func ServerTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// ClientConfig builds a TLS config that pins the relay CA.
func ClientConfig(caFile, serverName string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("cannot load CA certificate")
	}
	return &tls.Config{
		RootCAs:    roots,
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	}, nil
}
