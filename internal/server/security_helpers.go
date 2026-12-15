package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// isBlockedMetadataIP blocks cloud instance metadata / link-local addresses to prevent SSRF to IMDS.
func isBlockedMetadataIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	// AWS IPv6 IMDS fd00:ec2::254
	if ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return true
	}
	return false
}

// newSafeOutboundHTTPClient builds an outbound HTTP client with strict timeout,
// no automatic redirect following (prevents cross-origin credential/header leakage),
// and IMDS/link-local IP blocking in DialContext.
// When http.DefaultTransport is replaced by a test RoundTripper, it preserves it for offline tests.
func newSafeOutboundHTTPClient(timeout time.Duration) *http.Client {
	var tr http.RoundTripper
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		cloned := base.Clone()
		dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
		cloned.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip := net.ParseIP(host); ip != nil {
				if isBlockedMetadataIP(ip) {
					return nil, fmt.Errorf("outbound request to link-local/metadata IP %s blocked", ip.String())
				}
				return dialer.DialContext(ctx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				if isBlockedMetadataIP(ipAddr.IP) {
					return nil, fmt.Errorf("outbound host %s resolved to blocked metadata IP %s", host, ipAddr.IP.String())
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("outbound host %s resolved to no addresses", host)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		}
		tr = cloned
	} else {
		tr = http.DefaultTransport
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// sanitizeCSVCell neutralizes spreadsheet formula injection (CSV/DDE injection)
// on untrusted agent-discovered fields before writing them to CSV exports.
func sanitizeCSVCell(s string) string {
	trimmed := strings.TrimLeft(s, " \t")
	if trimmed == "" {
		return s
	}
	switch trimmed[0] {
	case '=', '+', '-', '@':
		return "'" + s
	}
	if strings.HasPrefix(s, "\t") || strings.HasPrefix(s, "\r") {
		return "'" + s
	}
	return s
}

// escapeYAMLDoubleQuoted escapes special characters for safe interpolation inside a double-quoted YAML scalar.
func escapeYAMLDoubleQuoted(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return r.Replace(s)
}
