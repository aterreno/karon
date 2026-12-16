package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func generateTestCertPEM(t *testing.T, cn string, notBefore, notAfter time.Time) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestPassiveTLSCertInspectionExpiryStatuses(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	expiredPath := filepath.Join(dir, "expired.crt")
	soonPath := filepath.Join(dir, "soon.crt")
	warnPath := filepath.Join(dir, "warn.crt")
	validPath := filepath.Join(dir, "valid.crt")

	_ = os.WriteFile(expiredPath, generateTestCertPEM(t, "old-api.corp.internal", now.AddDate(-1, 0, 0), now.Add(-5*24*time.Hour)), 0o600)
	_ = os.WriteFile(soonPath, generateTestCertPEM(t, "checkout.corp.internal", now.AddDate(0, -11, 0), now.Add(8*24*time.Hour)), 0o600)
	_ = os.WriteFile(warnPath, generateTestCertPEM(t, "portal.corp.internal", now.AddDate(0, -11, 0), now.Add(22*24*time.Hour)), 0o600)
	_ = os.WriteFile(validPath, generateTestCertPEM(t, "healthy.corp.internal", now.AddDate(0, -1, 0), now.AddDate(1, 0, 0)), 0o600)

	cases := []struct {
		path       string
		wantStatus string
		wantExp    bool
	}{
		{expiredPath, "expired", true},
		{soonPath, "expiring_soon", false},
		{warnPath, "warning", false},
		{validPath, "valid", false},
	}

	for _, tc := range cases {
		ci, ok := ParsePEMCertFile(tc.path, "pem-file", 443, "nginx", dir, now)
		if !ok {
			t.Fatalf("failed to parse %s", tc.path)
		}
		if ci.Status != tc.wantStatus || ci.IsExpired != tc.wantExp {
			t.Errorf("%s: got status=%q expired=%v, want status=%q expired=%v", tc.path, ci.Status, ci.IsExpired, tc.wantStatus, tc.wantExp)
		}
		if !ci.IsSelfSigned {
			t.Errorf("%s: expected self-signed=true", tc.path)
		}
	}

	// Verify Nginx config ssl_certificate extraction & CollectTLSCerts deduplication
	nginxConf := filepath.Join(dir, "nginx.conf")
	_ = os.WriteFile(nginxConf, []byte("server {\n  listen 443 ssl;\n  ssl_certificate "+soonPath+";\n}\n"), 0o600)

	procs := []model.ProcessInfo{
		{PID: 100, Name: "nginx", Runtime: "nginx", Cmdline: "nginx -c " + nginxConf, ServedDir: dir},
	}
	collected := CollectTLSCerts(procs, false)
	if len(collected) == 0 {
		t.Fatal("expected CollectTLSCerts to discover certs from nginx config & served dir")
	}
	foundSoon := false
	for _, c := range collected {
		if c.SubjectCN == "checkout.corp.internal" && c.Source == "nginx-config" {
			foundSoon = true
		}
	}
	if !foundSoon {
		t.Fatalf("expected nginx-config cert checkout.corp.internal in %+v", collected)
	}
}
