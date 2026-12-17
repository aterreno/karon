package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// EnrollmentCA signs host-scoped X.509 mTLS client certificates for 1-click agent enrollment and zero-downtime rotation.
type EnrollmentCA struct {
	Cert    *x509.Certificate
	CertPEM []byte
	Signer  crypto.Signer
	CertTTL time.Duration // Default 90 days
}

// LoadOrCreateEnrollmentCA loads an operator-supplied CA PEM pair or generates/persists an ECDSA P-256 internal CA.
func LoadOrCreateEnrollmentCA(certPath, keyPath string) (*EnrollmentCA, error) {
	if certPath != "" && keyPath != "" {
		if _, err := os.Stat(certPath); err == nil {
			return loadEnrollmentCAFiles(certPath, keyPath)
		}
	}
	ca, keyPEM, err := GenerateSelfSignedEnrollmentCA("Karon Internal Agent CA")
	if err != nil {
		return nil, err
	}
	if certPath != "" && keyPath != "" {
		if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
			return nil, err
		}
		if err := os.WriteFile(certPath, ca.CertPEM, 0o644); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return nil, err
		}
	}
	return ca, nil
}

func loadEnrollmentCAFiles(certPath, keyPath string) (*EnrollmentCA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read enroll CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read enroll CA key: %w", err)
	}
	cBlock, _ := pem.Decode(certPEM)
	if cBlock == nil {
		return nil, fmt.Errorf("invalid enroll CA cert PEM")
	}
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse enroll CA cert: %w", err)
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return nil, fmt.Errorf("invalid enroll CA key PEM")
	}
	var signer crypto.Signer
	if ecKey, err := x509.ParseECPrivateKey(kBlock.Bytes); err == nil {
		signer = ecKey
	} else if pkcs8, err := x509.ParsePKCS8PrivateKey(kBlock.Bytes); err == nil {
		if s, ok := pkcs8.(crypto.Signer); ok {
			signer = s
		}
	} else if rsaKey, err := x509.ParsePKCS1PrivateKey(kBlock.Bytes); err == nil {
		signer = rsaKey
	}
	if signer == nil {
		return nil, fmt.Errorf("unsupported enroll CA private key format")
	}
	return &EnrollmentCA{
		Cert:    cert,
		CertPEM: certPEM,
		Signer:  signer,
		CertTTL: 90 * 24 * time.Hour,
	}, nil
}

// GenerateSelfSignedEnrollmentCA creates an in-memory ECDSA P-256 CA suitable for signing agent mTLS client certs.
func GenerateSelfSignedEnrollmentCA(commonName string) (*EnrollmentCA, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: firstNonEmpty(commonName, "Karon Agent CA"), Organization: []string{"Karon"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return &EnrollmentCA{
		Cert:    cert,
		CertPEM: certPEM,
		Signer:  priv,
		CertTTL: 90 * 24 * time.Hour,
	}, keyPEM, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

// SignAgentCSR validates a PKCS#10 CSR and signs a host-scoped client authentication certificate.
func (ca *EnrollmentCA) SignAgentCSR(csrPEM []byte, cn string, ttl time.Duration) (certPEM []byte, serialHex string, notAfter time.Time, err error) {
	if ca == nil || ca.Cert == nil || ca.Signer == nil {
		return nil, "", time.Time{}, fmt.Errorf("enrollment CA is not configured")
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, "", time.Time{}, fmt.Errorf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", time.Time{}, fmt.Errorf("invalid CSR signature: %w", err)
	}
	if ttl <= 0 {
		ttl = ca.CertTTL
		if ttl <= 0 {
			ttl = 90 * 24 * time.Hour
		}
	}
	serial, err := randSerial()
	if err != nil {
		return nil, "", time.Time{}, err
	}
	now := time.Now().UTC()
	notAfter = now.Add(ttl)
	subjectCN := strings.TrimSpace(cn)
	if subjectCN == "" {
		subjectCN = strings.TrimSpace(csr.Subject.CommonName)
	}
	if subjectCN == "" {
		return nil, "", time.Time{}, fmt.Errorf("CSR common name is required")
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: subjectCN, Organization: []string{"Karon Agent"}},
		NotBefore:             now.Add(-2 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.Signer)
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("sign client cert: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), hex.EncodeToString(serial.Bytes()), notAfter, nil
}

// EnrollmentTokenRequest configures creation of a short-lived agent bootstrap join token.
type EnrollmentTokenRequest struct {
	Label       string `json:"label"`
	AppName     string `json:"app_name,omitempty"`
	Environment string `json:"environment,omitempty"`
	Team        string `json:"team,omitempty"`
	MaxUses     int    `json:"max_uses,omitempty"`
	TTLMinutes  int    `json:"ttl_minutes,omitempty"`
}

// EnrollmentTokenResponse returns the raw bootstrap token ONCE at mint time (only SHA-256 hash is stored in DB).
type EnrollmentTokenResponse struct {
	Token           string `json:"token"`
	TokenHash       string `json:"token_hash"`
	Label           string `json:"label"`
	AppName         string `json:"app_name,omitempty"`
	Environment     string `json:"environment"`
	Team            string `json:"team,omitempty"`
	MaxUses         int    `json:"max_uses"`
	ExpiresAt       string `json:"expires_at"`
	EnrollCommand   string `json:"enroll_command"`
}

// AgentEnrollRequest is sent by `karon-agent --enroll-token=...` with a freshly generated PKCS#10 CSR.
type AgentEnrollRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	CSRPEM   string `json:"csr_pem"`
}

// AgentEnrollResponse returns the newly signed X.509 mTLS client cert, root CA, and recommended rotation timestamp.
type AgentEnrollResponse struct {
	ClientCertPEM string `json:"client_cert_pem"`
	CACertPEM     string `json:"ca_cert_pem"`
	CommonName    string `json:"common_name"`
	Serial        string `json:"serial"`
	NotAfter      string `json:"not_after"`
	RotateAfter   string `json:"rotate_after"`
	AppName       string `json:"app_name,omitempty"`
	Environment   string `json:"environment,omitempty"`
	Team          string `json:"team,omitempty"`
}

func hashEnrollToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

// CreateEnrollmentToken mints a CSPRNG bootstrap token and persists ONLY its SHA-256 digest.
func (s *Store) CreateEnrollmentToken(ctx context.Context, req EnrollmentTokenRequest, createdBy, serverURL string) (*EnrollmentTokenResponse, error) {
	rawBytes := make([]byte, 24)
	if _, err := rand.Read(rawBytes); err != nil {
		return nil, err
	}
	rawToken := "krn_enroll_" + hex.EncodeToString(rawBytes)
	tokenHash := hashEnrollToken(rawToken)
	maxUses := req.MaxUses
	if maxUses <= 0 {
		maxUses = 1
	}
	if maxUses > 1000 {
		maxUses = 1000
	}
	ttlMin := req.TTLMinutes
	if ttlMin <= 0 {
		ttlMin = 60
	}
	if ttlMin > 60*24*7 {
		ttlMin = 60 * 24 * 7
	}
	now := time.Now().UTC()
	exp := now.Add(time.Duration(ttlMin) * time.Minute)
	env := firstNonEmpty(strings.TrimSpace(req.Environment), "prod")

	_, err := s.exec(ctx, `
		INSERT INTO enrollment_tokens (token_hash, label, app_name, environment, team, max_uses, used_count, expires_at, revoked, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?, 0, ?, ?)
	`, tokenHash, strings.TrimSpace(req.Label), strings.TrimSpace(req.AppName), env, strings.TrimSpace(req.Team),
		maxUses, exp.Format(time.RFC3339), createdBy, now.Format(time.RFC3339))
	if err != nil {
		return nil, fmt.Errorf("store enrollment token: %w", err)
	}
	srv := firstNonEmpty(strings.TrimRight(strings.TrimSpace(serverURL), "/"), "https://karon.internal:8080")
	cmd := fmt.Sprintf("karon-agent --server=%s --enroll-token=%s --enroll-dir=/var/lib/karon/pki", srv, rawToken)
	return &EnrollmentTokenResponse{
		Token:         rawToken,
		TokenHash:     tokenHash,
		Label:         strings.TrimSpace(req.Label),
		AppName:       strings.TrimSpace(req.AppName),
		Environment:   env,
		Team:          strings.TrimSpace(req.Team),
		MaxUses:       maxUses,
		ExpiresAt:     exp.Format(time.RFC3339),
		EnrollCommand: cmd,
	}, nil
}

// ConsumeEnrollmentToken validates and atomically consumes one use of a bootstrap join token.
func (s *Store) ConsumeEnrollmentToken(ctx context.Context, rawToken string) (appName, env, team string, err error) {
	if strings.TrimSpace(rawToken) == "" {
		return "", "", "", fmt.Errorf("missing enrollment token")
	}
	th := hashEnrollToken(rawToken)
	var maxUses, used, revoked int
	var expStr string
	if err := s.queryRow(ctx, `
		SELECT app_name, environment, team, max_uses, used_count, expires_at, revoked
		FROM enrollment_tokens WHERE token_hash = ?
	`, th).Scan(&appName, &env, &team, &maxUses, &used, &expStr, &revoked); err != nil {
		return "", "", "", fmt.Errorf("invalid enrollment token")
	}
	if revoked != 0 {
		return "", "", "", fmt.Errorf("enrollment token has been revoked")
	}
	exp, perr := time.Parse(time.RFC3339, expStr)
	if perr != nil || time.Now().UTC().After(exp) {
		return "", "", "", fmt.Errorf("enrollment token has expired")
	}
	if used >= maxUses {
		return "", "", "", fmt.Errorf("enrollment token usage limit reached")
	}
	res, err := s.exec(ctx, `
		UPDATE enrollment_tokens SET used_count = used_count + 1
		WHERE token_hash = ? AND used_count < max_uses AND revoked = 0
	`, th)
	if err != nil {
		return "", "", "", err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return "", "", "", fmt.Errorf("enrollment token already consumed")
	}
	return appName, env, team, nil
}
