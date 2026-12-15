package server

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// ServerTLSConfig holds server-side TLS & mutual TLS (mTLS) file paths.
type ServerTLSConfig struct {
	CertFile        string
	KeyFile         string
	ClientCAFile    string
	RequireAgentTLS bool // Require a verified mTLS client cert on agent snapshot ingest & CI policy gate endpoints
}

// Enabled reports whether HTTPS serving is configured.
func (c ServerTLSConfig) Enabled() bool {
	return strings.TrimSpace(c.CertFile) != "" && strings.TrimSpace(c.KeyFile) != ""
}

// MTLSEnabled reports whether a client CA is configured for mutual TLS certificate verification.
func (c ServerTLSConfig) MTLSEnabled() bool {
	return c.Enabled() && strings.TrimSpace(c.ClientCAFile) != ""
}

// BuildServerTLSConfig loads server TLS certificates and optional client CA pool for mTLS authentication.
// Uses tls.VerifyClientCertIfGiven so browser users and /healthz probes continue working over HTTPS while
// verified client certificates are exposed in r.TLS.VerifiedChains for strict agent-endpoint enforcement.
func BuildServerTLSConfig(cfg ServerTLSConfig) (*tls.Config, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server TLS keypair: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}

	if strings.TrimSpace(cfg.ClientCAFile) != "" {
		caPEM, err := os.ReadFile(cfg.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read client CA %s: %w", cfg.ClientCAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse client CA %s: no valid PEM certificates found", cfg.ClientCAFile)
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return tlsCfg, nil
}

// verifiedClientCertIdentity extracts the authenticated client certificate CommonName (or SAN)
// if the incoming TLS connection presented a certificate verified against the configured ClientCAs.
func verifiedClientCertIdentity(r *http.Request) (string, bool) {
	id, _, ok := verifiedClientCertInfo(r)
	return id, ok
}

// verifiedClientCertInfo extracts both the verified mTLS client identity and the leaf X.509 certificate's NotAfter expiry.
func verifiedClientCertInfo(r *http.Request) (string, time.Time, bool) {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return "", time.Time{}, false
	}
	leaf := r.TLS.PeerCertificates[0]
	id := strings.TrimSpace(leaf.Subject.CommonName)
	if id == "" && len(leaf.DNSNames) > 0 {
		id = leaf.DNSNames[0]
	}
	if id == "" && len(leaf.URIs) > 0 {
		id = leaf.URIs[0].String()
	}
	if id == "" {
		id = leaf.SerialNumber.String()
	}
	return id, leaf.NotAfter.UTC(), true
}
