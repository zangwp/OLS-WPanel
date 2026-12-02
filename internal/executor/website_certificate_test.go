package executor

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWebsiteTLSChecksKeyNamesAndRenewalExpiry(t *testing.T) {
	certPath := filepath.Join(t.TempDir(), "fullchain.pem")
	keyPath := filepath.Join(t.TempDir(), "privkey.pem")
	writePair := func(pair tls.Certificate) {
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
	valid, _ := securityTLSFixture(t, "*.example.com", false)
	writePair(valid)
	if _, err := validateWebsiteKeyPair(certPath, keyPath, "app.example.com", "www.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := validateWebsiteKeyPair(certPath, keyPath, "app.example.com", "example.com"); err == nil {
		t.Fatal("uncovered alias accepted")
	}
	expired, _ := securityTLSFixture(t, "app.example.com", true)
	writePair(expired)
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
	writePair(valid)
	if _, err := validateWebsiteKeyPair(certPath, keyPath, "app.example.com", ""); err == nil {
		t.Fatal("mismatched key accepted")
	}
}
