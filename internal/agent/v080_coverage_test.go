package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestClientTLSAndEvaluateSnapshotPolicy(t *testing.T) {
	// Missing CA file returns error
	if _, err := NewClientWithTLS("https://karon.internal", "", TLSConfig{CACert: "/nonexistent/ca.pem"}); err == nil {
		t.Fatal("expected error for missing CA cert")
	}
	// Bad PEM returns error
	tmpDir := t.TempDir()
	badPEM := filepath.Join(tmpDir, "bad.pem")
	_ = os.WriteFile(badPEM, []byte("not-a-cert"), 0o600)
	if _, err := NewClientWithTLS("https://karon.internal", "", TLSConfig{CACert: badPEM}); err == nil {
		t.Fatal("expected error for invalid PEM")
	}

	// Valid self-signed CA + client cert/key succeeds
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "karon-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	caPath := filepath.Join(tmpDir, "ca.pem")
	keyPath := filepath.Join(tmpDir, "key.pem")
	_ = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	keyBytes, _ := x509.MarshalECPrivateKey(priv)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}), 0o600)

	c, err := NewClientWithTLS("https://karon.internal", "secret-tok", TLSConfig{CACert: caPath, ClientCert: caPath, ClientKey: keyPath})
	if err != nil {
		t.Fatalf("NewClientWithTLS valid mTLS failed: %v", err)
	}

	// In-memory EvaluateSnapshotPolicy PASS & FAIL
	c.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "Bearer secret-tok" {
				t.Errorf("missing bearer auth header")
			}
			statusBody := `{"overall_status":"PASS"}`
			if strings.Contains(r.URL.RawQuery, "fail_on=low") {
				statusBody = `{"overall_status":"FAIL"}`
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(statusBody)),
			}, nil
		}),
	}
	pass, _, err := c.EvaluateSnapshotPolicy(context.Background(), &model.Snapshot{}, "high")
	if err != nil || !pass {
		t.Fatalf("expected PASS, got pass=%v err=%v", pass, err)
	}
	fail, _, err := c.EvaluateSnapshotPolicy(context.Background(), &model.Snapshot{}, "low")
	if err != nil || fail {
		t.Fatalf("expected FAIL, got pass=%v err=%v", fail, err)
	}
}

func TestAgentHelpersCoverageBoost(t *testing.T) {
	// deriveAppNameFromImage
	if got := deriveAppNameFromImage("ghcr.io/org/order-api:v1.2@sha256:abc"); got != "order-api" {
		t.Errorf("deriveAppNameFromImage = %q", got)
	}

	// classifyBindExposure + exposureRank
	if classifyBindExposure("127.0.0.1") != "loopback" || classifyBindExposure("10.0.0.5") != "network" || classifyBindExposure("8.8.8.8") != "internet" {
		t.Fatal("unexpected bind exposure classification")
	}
	if exposureRank("internet") <= exposureRank("network") || exposureRank("network") <= exposureRank("loopback") {
		t.Fatal("unexpected exposure rank order")
	}

	// InferServiceProtocol full matrix
	for port, want := range map[uint32]string{
		5432: "postgres", 1521: "oracle", 1433: "mssql", 3306: "mysql",
		6379: "redis", 27017: "mongodb", 9092: "kafka", 5672: "rabbitmq",
		61616: "activemq", 446: "db2", 1414: "ibm-mq", 9200: "elasticsearch",
		11211: "memcached", 443: "https", 8080: "http", 50051: "grpc", 12345: "tcp",
	} {
		if got := InferServiceProtocol(port); got != want {
			t.Errorf("InferServiceProtocol(%d) = %q, want %q", port, got, want)
		}
	}

	// applyEnvVersionFallback across runtimes
	for rt, env := range map[string]string{
		"nodejs": "NODE_VERSION=v22.11.0", "python": "PYTHON_VERSION=3.12.7",
		"java": "JAVA_VERSION=21.0.5", "go": "GOLANG_VERSION=1.24.0",
		"rust": "RUST_VERSION=1.82.0", "elixir": "ELIXIR_VERSION=1.17.3",
		"php": "PHP_VERSION=8.3.12", "ruby": "RUBY_VERSION=3.3.5",
		"dotnet": "DOTNET_VERSION=8.0.10", "nginx": "NGINX_VERSION=1.27.2",
	} {
		pi := &model.ProcessInfo{Runtime: rt}
		applyEnvVersionFallback(pi, []string{env})
		if pi.RuntimeVersion == "" {
			t.Errorf("applyEnvVersionFallback failed for %s (%s)", rt, env)
		}
	}

	// package.json & Cargo.toml & pyproject.toml repository + npm node_modules license enrichment
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"demo","repository":{"type":"git","url":"git+https://github.com/acme/web.git"}}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname = \"svc\"\nrepository = \"https://github.com/acme/rust-svc\"\n"), 0o600)
	if got := SanitizeRepoURL(readPackageJSONRepo(filepath.Join(dir, "package.json"))); got != "https://github.com/acme/web" {
		t.Errorf("readPackageJSONRepo = %q", got)
	}
	if got := readTOMLRepoField(filepath.Join(dir, "Cargo.toml"), "repository"); got != "https://github.com/acme/rust-svc" {
		t.Errorf("readTOMLRepoField = %q", got)
	}

	modDir := filepath.Join(dir, "node_modules", "sample-lib")
	_ = os.MkdirAll(modDir, 0o755)
	_ = os.WriteFile(filepath.Join(modDir, "package.json"), []byte(`{"name":"sample-lib","license":{"type":"Apache-2.0"}}`), 0o600)
	comps := []model.CycloneDXComponent{
		{Name: "sample-lib", Version: "1.0.0", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
		{Name: "../../escape", Version: "1.0.0", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
	}
	enrichNpmNodeModulesLicenses(dir, comps)
	if comps[0].PrimaryLicense() != "Apache-2.0" {
		t.Errorf("enrichNpmNodeModulesLicenses got %q", comps[0].PrimaryLicense())
	}

	// detectArtifactModTime + isExcluded + boundCaches
	if detectArtifactModTime(dir, "package.json", "").IsZero() {
		t.Error("expected non-zero artifact mod time")
	}
	cfg := DefaultConfig()
	cfg.Scan.ExcludePaths = []string{"/opt/ignored"}
	c := NewProcessCrawler(cfg)
	if !c.isExcluded("/opt/ignored/bin", "", "") || c.isExcluded("/srv/app/bin", "/srv/app", "node app.js") {
		t.Error("unexpected isExcluded result")
	}
	for i := 0; i < maxCrawlerCacheEntries+5; i++ {
		c.versionCache[string(rune(i+1))] = versionResult{version: "1.0"}
	}
	c.boundCaches()
	if len(c.versionCache) != 0 {
		t.Error("expected boundCaches to reset oversized cache")
	}
}
