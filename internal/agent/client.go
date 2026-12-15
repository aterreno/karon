package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/aterreno/karon/internal/model"
)

// Client submits collected snapshots to karon-server with gzip compression,
// exponential backoff retries on transient errors, and optional enterprise CA / mTLS.
type Client struct {
	serverURL    string
	apiKey       string
	httpClient   *http.Client
	maxAttempts  int
	retryBaseDur time.Duration
}

func NewClient(serverURL, apiKey string) *Client {
	return &Client{
		serverURL:    serverURL,
		apiKey:       apiKey,
		maxAttempts:  3,
		retryBaseDur: 500 * time.Millisecond,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// NewClientWithTLS constructs a Client supporting custom enterprise root CAs and mTLS client certificates.
func NewClientWithTLS(serverURL, apiKey string, tlsCfg TLSConfig) (*Client, error) {
	c := NewClient(serverURL, apiKey)
	if tlsCfg.CACert == "" && tlsCfg.ClientCert == "" && !tlsCfg.InsecureSkipVerify {
		return c, nil
	}

	tcfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: tlsCfg.InsecureSkipVerify, //nolint:gosec // operator-configured
	}
	if tlsCfg.CACert != "" {
		pemBytes, err := os.ReadFile(tlsCfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert %s: %w", tlsCfg.CACert, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse ca_cert %s: no valid PEM certificates found", tlsCfg.CACert)
		}
		tcfg.RootCAs = pool
	}
	if tlsCfg.ClientCert != "" && tlsCfg.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(tlsCfg.ClientCert, tlsCfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load mTLS client keypair: %w", err)
		}
		tcfg.Certificates = []tls.Certificate{cert}
	}

	c.httpClient = &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tcfg},
	}
	return c, nil
}

// Submit sends a Snapshot (gzip-compressed JSON) to POST /api/v1/snapshots with exponential backoff retries.
func (c *Client) Submit(ctx context.Context, snap *model.Snapshot) error {
	raw, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("marshal snapshot: %w", err)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		return fmt.Errorf("gzip snapshot: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("close gzip: %w", err)
	}
	payload := buf.Bytes()

	attempts := c.maxAttempts
	if attempts < 1 {
		attempts = 1
	}
	baseDur := c.retryBaseDur
	if baseDur <= 0 {
		baseDur = 250 * time.Millisecond
	}

	endpoint := c.serverURL + "/api/v1/snapshots"
	var lastErr error

	for attempt := 1; attempt <= attempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		if c.apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("submit to %s: %w", endpoint, err)
		} else {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			resp.Body.Close()
			if resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("server returned %d: %s", resp.StatusCode, string(body))
			// Never retry permanent client errors (400, 401, 403, 404, 413)
			if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				return lastErr
			}
		}

		if attempt < attempts {
			wait := baseDur << (attempt - 1)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	return lastErr
}

// EvaluateSnapshotPolicy sends a candidate CI snapshot (e.g. from --scan-image) to
// POST /api/v1/policies/evaluate-snapshot without mutating production inventory.
func (c *Client) EvaluateSnapshotPolicy(ctx context.Context, snap *model.Snapshot, failOn string) (bool, []byte, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return false, nil, fmt.Errorf("marshal candidate snapshot: %w", err)
	}
	if failOn == "" {
		failOn = "high"
	}
	endpoint := fmt.Sprintf("%s/api/v1/policies/evaluate-snapshot?fail_on=%s", c.serverURL, failOn)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return false, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, nil, fmt.Errorf("policy evaluate %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 400 {
		return false, body, fmt.Errorf("policy gate returned %d: %s", resp.StatusCode, string(body))
	}
	var parsed struct {
		OverallStatus string `json:"overall_status"`
	}
	_ = json.Unmarshal(body, &parsed)
	return parsed.OverallStatus == "PASS", body, nil
}
