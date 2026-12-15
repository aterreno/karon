package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxTrackedRateLimitIPs = 2048
	maxConcurrentIngests   = 32
)

type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

// ipRateLimiter is a zero-dependency bounded per-IP token bucket rate limiter.
type ipRateLimiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	buckets map[string]*tokenBucket
}

func newIPRateLimiter(ratePerSec, burst float64) *ipRateLimiter {
	return &ipRateLimiter{
		rate:    ratePerSec,
		burst:   burst,
		buckets: make(map[string]*tokenBucket),
	}
}

func (l *ipRateLimiter) Allow(ip string) bool {
	if l == nil {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) >= maxTrackedRateLimitIPs {
		// Evict stale buckets (>5m idle) or reset if flooded by spoofed IPs
		for k, b := range l.buckets {
			if now.Sub(b.lastSeen) > 5*time.Minute {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= maxTrackedRateLimitIPs {
			l.buckets = make(map[string]*tokenBucket)
		}
	}

	b, ok := l.buckets[ip]
	if !ok {
		l.buckets[ip] = &tokenBucket{tokens: l.burst - 1, lastSeen: now}
		return true
	}
	elapsed := now.Sub(b.lastSeen).Seconds()
	b.lastSeen = now
	b.tokens += elapsed * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// verifyMutationCSRF provides defense-in-depth CSRF protection on browser cookie-authenticated
// mutating HTTP requests (POST/PUT/PATCH/DELETE) alongside SameSite=Lax cookies.
// Requests using explicit Bearer tokens or without a browser session cookie are unaffected.
func verifyMutationCSRF(r *http.Request, corsOrigin string) error {
	if r == nil {
		return nil
	}
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return nil
	}
	// Only enforce browser CSRF checks when a browser session cookie is attached (not pure Bearer/mTLS API clients)
	if _, err := r.Cookie(sessionCookieName); err != nil {
		return nil
	}
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return nil
	}

	// 1. Modern Fetch Metadata header check (Chrome/Firefox/Safari/Edge)
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs != "" && sfs != "same-origin" && sfs != "none" {
		return fmt.Errorf("cross-site browser mutation blocked (Sec-Fetch-Site=%s)", sfs)
	}

	// 2. Origin header check against request Host (or explicitly configured non-wildcard CORSOrigin)
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if corsOrigin != "" && corsOrigin != "*" && strings.EqualFold(origin, corsOrigin) {
			return nil
		}
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !strings.EqualFold(u.Host, r.Host) {
			return fmt.Errorf("cross-origin browser mutation blocked (origin=%s host=%s)", origin, r.Host)
		}
		return nil
	}

	// 3. Fallback when both Sec-Fetch-Site and Origin are absent: validate Referer if present, else reject unless same-origin Fetch Metadata was supplied
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !strings.EqualFold(u.Host, r.Host) {
			return fmt.Errorf("cross-origin browser mutation blocked (referer=%s host=%s)", ref, r.Host)
		}
		return nil
	}
	if sfs == "" {
		return fmt.Errorf("missing Origin/Sec-Fetch-Site/Referer header on cookie-authenticated mutation")
	}
	return nil
}
