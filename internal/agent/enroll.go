package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// EnrollResult captures the locally persisted X.509 mTLS identity minted during 1-click enrollment or rotation.
type EnrollResult struct {
	ClientCertPath string
	ClientKeyPath  string
	CACertPath     string
	CommonName     string
	NotAfter       time.Time
	AppName        string
	Environment    string
	Team           string
}

// GenerateAgentCSR generates a fresh ECDSA P-256 private key and PKCS#10 CSR PEM for host-scoped mTLS enrollment.
func GenerateAgentCSR(commonName string) (keyPEM []byte, csrPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cn := strings.TrimSpace(commonName)
	if cn == "" {
		cn = "agent:unknown"
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn, Organization: []string{"Karon Agent"}},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), nil
}

// EnrollAgent exchanges a short-lived bootstrap token + fresh CSR for a host-scoped mTLS client certificate
// persisted securely under enrollDir (client.key at 0600, client.crt and ca.crt at 0644).
func EnrollAgent(ctx context.Context, serverURL, token, hostname, enrollDir string, httpClient *http.Client) (*EnrollResult, error) {
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("enrollment token is required")
	}
	if strings.TrimSpace(enrollDir) == "" {
		return nil, fmt.Errorf("enroll directory is required")
	}
	cn := "agent:" + strings.TrimSpace(hostname)
	if cn == "agent:" {
		cn = "agent:karon-host"
	}
	keyPEM, csrPEM, err := GenerateAgentCSR(cn)
	if err != nil {
		return nil, err
	}
	payload, _ := json.Marshal(map[string]string{
		"token":    strings.TrimSpace(token),
		"hostname": strings.TrimSpace(hostname),
		"csr_pem":  string(csrPEM),
	})
	endpoint := strings.TrimRight(strings.TrimSpace(serverURL), "/") + "/api/v1/enrollment/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("enroll POST: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("enrollment failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		ClientCertPEM string `json:"client_cert_pem"`
		CACertPEM     string `json:"ca_cert_pem"`
		CommonName    string `json:"common_name"`
		NotAfter      string `json:"not_after"`
		AppName       string `json:"app_name"`
		Environment   string `json:"environment"`
		Team          string `json:"team"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode enroll response: %w", err)
	}
	if strings.TrimSpace(out.ClientCertPEM) == "" {
		return nil, fmt.Errorf("enrollment response missing client_cert_pem")
	}
	return writeEnrolledPKI(enrollDir, keyPEM, []byte(out.ClientCertPEM), []byte(out.CACertPEM), out.CommonName, out.NotAfter, out.AppName, out.Environment, out.Team)
}

// CertNeedsRotation inspects a local client certificate PEM and returns true if it expires within renewBefore.
func CertNeedsRotation(certPath string, renewBefore time.Duration) (bool, time.Time, string, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return false, time.Time{}, "", err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return false, time.Time{}, "", fmt.Errorf("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false, time.Time{}, "", err
	}
	if renewBefore <= 0 {
		renewBefore = 14 * 24 * time.Hour
	}
	return time.Until(cert.NotAfter) <= renewBefore, cert.NotAfter, cert.Subject.CommonName, nil
}

// RotateAgentCertIfNeeded checks the agent's current mTLS client cert and seamlessly rotates it via
// POST /api/v1/enrollment/rotate before expiry without requiring a process restart.
func RotateAgentCertIfNeeded(ctx context.Context, client *Client, enrollDir string, renewBefore time.Duration) (bool, error) {
	if client == nil || strings.TrimSpace(enrollDir) == "" {
		return false, nil
	}
	certPath := filepath.Join(enrollDir, "client.crt")
	needs, _, cn, err := CertNeedsRotation(certPath, renewBefore)
	if err != nil || !needs {
		return false, nil
	}
	keyPEM, csrPEM, err := GenerateAgentCSR(cn)
	if err != nil {
		return false, err
	}
	payload, _ := json.Marshal(map[string]string{
		"csr_pem": string(csrPEM),
	})
	endpoint := strings.TrimRight(client.serverURL, "/") + "/api/v1/enrollment/rotate"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if client.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+client.apiKey)
	}
	resp, err := client.httpClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return false, fmt.Errorf("cert rotation failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		ClientCertPEM string `json:"client_cert_pem"`
		CACertPEM     string `json:"ca_cert_pem"`
		CommonName    string `json:"common_name"`
		NotAfter      string `json:"not_after"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return false, err
	}
	if _, err := writeEnrolledPKI(enrollDir, keyPEM, []byte(out.ClientCertPEM), []byte(out.CACertPEM), out.CommonName, out.NotAfter, "", "", ""); err != nil {
		return false, err
	}
	return true, nil
}

func writeEnrolledPKI(enrollDir string, keyPEM, certPEM, caPEM []byte, cn, notAfterStr, appName, env, team string) (*EnrollResult, error) {
	if err := os.MkdirAll(enrollDir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(enrollDir, "client.key")
	certPath := filepath.Join(enrollDir, "client.crt")
	caPath := filepath.Join(enrollDir, "ca.crt")

	// Atomic write via temp files so hot-reloading TLS handshakes never observe partial PEM files.
	writeAtomic := func(dst string, data []byte, perm os.FileMode) error {
		tmp := dst + ".tmp"
		if err := os.WriteFile(tmp, data, perm); err != nil {
			return err
		}
		return os.Rename(tmp, dst)
	}
	if err := writeAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(caPEM)) > 0 {
		if err := writeAtomic(caPath, caPEM, 0o644); err != nil {
			return nil, err
		}
	}
	exp, _ := time.Parse(time.RFC3339, notAfterStr)
	return &EnrollResult{
		ClientCertPath: certPath,
		ClientKeyPath:  keyPath,
		CACertPath:     caPath,
		CommonName:     cn,
		NotAfter:       exp,
		AppName:        appName,
		Environment:    env,
		Team:           team,
	}, nil
}
