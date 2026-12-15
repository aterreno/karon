package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultAuditRingCapacity = 500

// AuditEvent is one immutable, SHA-256 hash-chained JSONL SIEM record.
type AuditEvent struct {
	Seq       int64          `json:"seq"`
	Timestamp string         `json:"timestamp"`
	Action    string         `json:"action"`
	Actor     string         `json:"actor"`
	Role      string         `json:"role,omitempty"`
	SourceIP  string         `json:"source_ip,omitempty"`
	Target    string         `json:"target,omitempty"`
	Status    string         `json:"status"` // ok, denied, error
	Details   map[string]any `json:"details,omitempty"`
	PrevHash  string         `json:"prev_hash"`
	EntryHash string         `json:"entry_hash"`
}

// AuditLogger maintains an append-only tamper-evident SHA-256 hash chain in memory
// and optionally streams JSONL lines to an external file (ready for Splunk, Datadog, Elastic, Fluent Bit).
type AuditLogger struct {
	mu       sync.Mutex
	filePath string
	file     *os.File
	seq      int64
	lastHash string
	ring     []AuditEvent
	capacity int
}

// NewAuditLogger creates an AuditLogger. When filePath is empty it operates as a bounded in-memory ring buffer.
func NewAuditLogger(filePath string) (*AuditLogger, error) {
	al := &AuditLogger{
		filePath: strings.TrimSpace(filePath),
		lastHash: strings.Repeat("0", 64),
		capacity: defaultAuditRingCapacity,
		ring:     make([]AuditEvent, 0, 64),
	}
	if al.filePath != "" {
		dir := filepath.Dir(al.filePath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("create audit log dir %s: %w", dir, err)
			}
		}
		f, err := os.OpenFile(al.filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open audit log %s: %w", al.filePath, err)
		}
		al.file = f
	}
	return al, nil
}

// FileEnabled reports whether JSONL file persistence is active.
func (a *AuditLogger) FileEnabled() bool {
	if a == nil {
		return false
	}
	return a.file != nil
}

// Close flushes and closes any open audit log file handle.
func (a *AuditLogger) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file != nil {
		err := a.file.Close()
		a.file = nil
		return err
	}
	return nil
}

// Record appends a hash-chained event to the ring buffer and optional JSONL file.
func (a *AuditLogger) Record(ev AuditEvent) AuditEvent {
	if a == nil {
		return ev
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	a.seq++
	ev.Seq = a.seq
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if ev.Actor == "" {
		ev.Actor = "system"
	}
	if ev.Status == "" {
		ev.Status = "ok"
	}
	ev.PrevHash = a.lastHash
	ev.EntryHash = ""
	ev.EntryHash = computeAuditHash(ev)
	a.lastHash = ev.EntryHash

	if len(a.ring) >= a.capacity {
		copy(a.ring, a.ring[1:])
		a.ring[len(a.ring)-1] = ev
	} else {
		a.ring = append(a.ring, ev)
	}

	if a.file != nil {
		if line, err := json.Marshal(ev); err == nil {
			_, _ = a.file.Write(append(line, '\n'))
		}
	}
	return ev
}

// List returns recent audit events (newest first unless chronological=true), optionally filtered by action prefix.
func (a *AuditLogger) List(actionFilter string, limit int, chronological bool) []AuditEvent {
	if a == nil {
		return []AuditEvent{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	if limit <= 0 || limit > a.capacity {
		limit = 100
	}
	af := strings.ToLower(strings.TrimSpace(actionFilter))
	matched := make([]AuditEvent, 0, len(a.ring))
	for _, ev := range a.ring {
		if af != "" && !strings.HasPrefix(strings.ToLower(ev.Action), af) {
			continue
		}
		matched = append(matched, ev)
	}
	if len(matched) > limit {
		matched = matched[len(matched)-limit:]
	}
	if !chronological {
		for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
			matched[i], matched[j] = matched[j], matched[i]
		}
	}
	return matched
}

// WriteJSONL streams matching events as newline-delimited JSON in chronological order (ideal for SIEM ingestion).
func (a *AuditLogger) WriteJSONL(w io.Writer, actionFilter string, limit int) error {
	events := a.List(actionFilter, limit, true)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			return err
		}
	}
	return nil
}

// VerifyAuditChain validates that a chronological slice of AuditEvents has an unbroken SHA-256 hash chain.
func VerifyAuditChain(events []AuditEvent) error {
	for i, ev := range events {
		expected := computeAuditHash(AuditEvent{
			Seq:       ev.Seq,
			Timestamp: ev.Timestamp,
			Action:    ev.Action,
			Actor:     ev.Actor,
			Role:      ev.Role,
			SourceIP:  ev.SourceIP,
			Target:    ev.Target,
			Status:    ev.Status,
			Details:   ev.Details,
			PrevHash:  ev.PrevHash,
		})
		if ev.EntryHash != expected {
			return fmt.Errorf("audit chain tampered at seq=%d: hash mismatch", ev.Seq)
		}
		if i > 0 && ev.PrevHash != events[i-1].EntryHash {
			return fmt.Errorf("audit chain broken between seq=%d and seq=%d", events[i-1].Seq, ev.Seq)
		}
	}
	return nil
}

func computeAuditHash(ev AuditEvent) string {
	ev.EntryHash = ""
	raw, _ := json.Marshal(ev)
	sum := sha256.Sum256(append([]byte(ev.PrevHash+"|"), raw...))
	return hex.EncodeToString(sum[:])
}

func isTrustedProxyIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

func requestSourceIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	peerHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || peerHost == "" {
		peerHost = strings.TrimSpace(r.RemoteAddr)
	}
	// Only trust X-Forwarded-For when the immediate TCP peer is a trusted loopback/private reverse proxy.
	if isTrustedProxyIP(peerHost) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if parts := strings.Split(xff, ","); len(parts) > 0 {
				if candidate := strings.TrimSpace(parts[0]); net.ParseIP(candidate) != nil {
					return candidate
				}
			}
		}
	}
	return peerHost
}
