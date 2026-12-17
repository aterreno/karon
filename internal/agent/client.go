package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

const maxSpoolFiles = 10

var spoolSeq atomic.Uint64

type permanentClientError struct {
	status int
	msg    string
}

func (e *permanentClientError) Error() string {
	return fmt.Sprintf("server returned %d: %s", e.status, e.msg)
}

func isPermanentClientError(err error) bool {
	var pe *permanentClientError
	return errors.As(err, &pe)
}

// Client submits collected snapshots to karon-server with gzip compression,
// jittered exponential backoff retries on transient errors, optional bounded disk spooling,
// and optional enterprise CA / mTLS.
type Client struct {
	serverURL    string
	apiKey       string
	spoolDir     string
	httpClient   *http.Client
	maxAttempts  int
	retryBaseDur time.Duration
}

// SetSpoolDir enables optional bounded local disk spooling (max 10 gzipped snapshots)
// so transient karon-server outages never lose discovery sweeps.
func (c *Client) SetSpoolDir(dir string) {
	c.spoolDir = strings.TrimSpace(dir)
}

func NewClient(serverURL, apiKey string) *Client {
	return &Client{
		serverURL:    strings.TrimRight(strings.TrimSpace(serverURL), "/"),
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
	if (tlsCfg.ClientCert != "" && tlsCfg.ClientKey == "") || (tlsCfg.ClientCert == "" && tlsCfg.ClientKey != "") {
		return nil, fmt.Errorf("mTLS requires both client_cert and client_key")
	}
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
		// Validate keypair upfront (fail-fast on bad paths), then use GetClientCertificate to hot-reload
		// automatically after zero-restart mTLS certificate rotation.
		if _, err := tls.LoadX509KeyPair(tlsCfg.ClientCert, tlsCfg.ClientKey); err != nil {
			return nil, fmt.Errorf("load mTLS client keypair: %w", err)
		}
		certFile, keyFile := tlsCfg.ClientCert, tlsCfg.ClientKey
		tcfg.GetClientCertificate = func(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				return nil, err
			}
			return &cert, nil
		}
	}

	// Clone http.DefaultTransport to preserve corporate HTTP_PROXY/HTTPS_PROXY/NO_PROXY and dial/TLS timeouts.
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	tr.TLSClientConfig = tcfg
	c.httpClient = &http.Client{
		Timeout:   30 * time.Second,
		Transport: tr,
	}
	return c, nil
}

// Submit sends a Snapshot (gzip-compressed JSON) to POST /api/v1/snapshots with jittered exponential backoff retries.
// If SpoolDir is configured, failed transient submissions are spooled to disk (bounded FIFO) and automatically
// flushed once karon-server recovers.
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

	if err := c.postGzipPayload(ctx, payload); err != nil {
		// Only spool transient/network/5xx/429 errors — never poison the disk spool queue with permanently invalid 4xx payloads.
		if c.spoolDir != "" && !isPermanentClientError(err) {
			_ = c.spoolPayload(payload)
		}
		return err
	}
	if c.spoolDir != "" {
		c.FlushSpool(ctx)
	}
	return nil
}

func (c *Client) postGzipPayload(ctx context.Context, payload []byte) error {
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
			// Never retry permanent client errors (400, 401, 403, 404, 413, 422)
			if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				return &permanentClientError{status: resp.StatusCode, msg: string(body)}
			}
		}

		if attempt < attempts {
			baseWait := baseDur << (attempt - 1)
			// ±25% jitter prevents fleet-wide synchronized retry storms after a server restart
			jitterFactor := 0.75 + rand.Float64()*0.5
			wait := time.Duration(float64(baseWait) * jitterFactor)
			if wait < 10*time.Millisecond {
				wait = 10 * time.Millisecond
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	return lastErr
}

func (c *Client) spoolPayload(payload []byte) error {
	if err := os.MkdirAll(c.spoolDir, 0o700); err != nil {
		return err
	}
	seq := spoolSeq.Add(1)
	name := fmt.Sprintf("snap-%d-%06d.json.gz", time.Now().UTC().UnixNano(), seq)
	dest := filepath.Join(c.spoolDir, name)
	if err := os.WriteFile(dest, payload, 0o600); err != nil {
		return err
	}
	// Enforce bounded disk queue (evict oldest beyond maxSpoolFiles)
	entries, err := os.ReadDir(c.spoolDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json.gz") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for len(names) > maxSpoolFiles {
		_ = os.Remove(filepath.Join(c.spoolDir, names[0]))
		names = names[1:]
	}
	return nil
}

// FlushSpool attempts to drain any previously spooled snapshots in FIFO order.
func (c *Client) FlushSpool(ctx context.Context) int {
	if c.spoolDir == "" {
		return 0
	}
	entries, err := os.ReadDir(c.spoolDir)
	if err != nil {
		return 0
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json.gz") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	flushed := 0
	for _, name := range names {
		full := filepath.Join(c.spoolDir, name)
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		if err := c.postGzipPayload(ctx, data); err != nil {
			if isPermanentClientError(err) {
				// Evict permanently malformed/oversized 4xx snapshots (except 401/403 auth rotation) so queue doesn't deadlock forever.
				if pe, ok := err.(*permanentClientError); ok && pe.status != http.StatusUnauthorized && pe.status != http.StatusForbidden {
					_ = os.Remove(full)
					continue
				}
			}
			break // Server unavailable or auth expired; keep remaining spooled items
		}
		_ = os.Remove(full)
		flushed++
	}
	return flushed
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
	endpoint := fmt.Sprintf("%s/api/v1/policies/evaluate-snapshot?fail_on=%s", c.serverURL, url.QueryEscape(failOn))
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
