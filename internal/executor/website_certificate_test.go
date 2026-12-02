package executor

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeWebsiteTLSFixture(t *testing.T, certPath, keyPath string, pair tls.Certificate) {
	t.Helper()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	if err := os.WriteFile(certPath, cert, 0600); err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWebsiteTLSChecksKeyNamesAndRenewalExpiry(t *testing.T) {
	certPath := filepath.Join(t.TempDir(), "fullchain.pem")
	keyPath := filepath.Join(t.TempDir(), "privkey.pem")
	valid, _ := securityTLSFixture(t, "*.example.com", false)
	writeWebsiteTLSFixture(t, certPath, keyPath, valid)
	if _, err := validateWebsiteKeyPair(certPath, keyPath, "app.example.com", "www.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := validateWebsiteKeyPair(certPath, keyPath, "app.example.com", "example.com"); err == nil {
		t.Fatal("uncovered alias accepted")
	}
	expired, _ := securityTLSFixture(t, "app.example.com", true)
	writeWebsiteTLSFixture(t, certPath, keyPath, expired)
	if _, err := validateWebsiteKeyPair(certPath, keyPath, "app.example.com", ""); err == nil {
		t.Fatal("expired replacement accepted")
	}
	if expiry, err := websiteRenewalExpiry(certPath, "app.example.com"); err != nil || !expiry.Before(time.Now()) {
		t.Fatalf("renewal expiry %v: %v", expiry, err)
	}
	if _, err := websiteRenewalExpiry(certPath, "other.example.com"); err == nil {
		t.Fatal("wrong existing domain accepted")
	}
	valid.PrivateKey = expired.PrivateKey
	writeWebsiteTLSFixture(t, certPath, keyPath, valid)
	if _, err := validateWebsiteKeyPair(certPath, keyPath, "app.example.com", ""); err == nil {
		t.Fatal("mismatched key accepted")
	}
}

func TestWebsiteTLSRequiresServerAuthWhenEKUIsRestricted(t *testing.T) {
	const host = "usage.example.com"
	pair, _ := securityTLSFixture(t, host, false)
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(pair.Certificate[1])
	if err != nil {
		t.Fatal(err)
	}
	fixtureKey := pair.PrivateKey.(*ecdsa.PrivateKey)
	unknown := []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 55555, 1}}
	for _, tc := range []struct {
		name     string
		eku      []x509.ExtKeyUsage
		other    []asn1.ObjectIdentifier
		accepted bool
	}{
		{"no usage restriction", nil, nil, true},
		{"any purpose", []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, nil, true},
		{"private CA server certificate", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil, true},
		{"multiple purposes", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, unknown, true},
		{"client only", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, false},
		{"unrecognized purpose only", nil, unknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certPath, keyPath := filepath.Join(t.TempDir(), "chain.pem"), filepath.Join(t.TempDir(), "key.pem")
			leaf.ExtKeyUsage, leaf.UnknownExtKeyUsage = tc.eku, tc.other
			der, err := x509.CreateCertificate(rand.Reader, leaf, ca, leaf.PublicKey, fixtureKey)
			if err != nil {
				t.Fatal(err)
			}
			pair.Certificate[0] = der
			writeWebsiteTLSFixture(t, certPath, keyPath, pair)
			_, err = validateWebsiteKeyPair(certPath, keyPath, host, "")
			if (err == nil) != tc.accepted {
				t.Fatalf("accepted=%v, err=%v", tc.accepted, err)
			}
		})
	}
}
