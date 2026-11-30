package pki

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCAAndIssue(t *testing.T) {
	dir := t.TempDir()
	ca, err := InitCA(dir, "Test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InitCA(dir, "again", time.Hour); err == nil {
		t.Fatal("expected refusal to overwrite the CA")
	}
	loaded, err := LoadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Cert.Equal(ca.Cert) {
		t.Fatal("loaded CA differs")
	}
	crt, key, err := loaded.Issue(dir, "agent", []string{"srv-1.example.com", "10.0.0.1"}, ServerAuth, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "srv-1.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, "agent.key"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode())
	}
	ccrt, _, err := loaded.Issue(dir, "central", nil, ClientAuth, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(ccrt)
	if len(b) == 0 {
		t.Fatal("empty client cert")
	}
}
