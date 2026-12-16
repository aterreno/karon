package agent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

var (
	reNginxSSLCert  = regexp.MustCompile(`(?i)\bssl_certificate\s+([^;\s]+)\s*;`)
	reApacheSSLCert = regexp.MustCompile(`(?i)\bSSLCertificateFile\s+["']?([^"'\s#]+)["']?`)
	commonTLSPorts  = map[uint32]bool{
		443: true, 636: true, 993: true, 995: true,
		4443: true, 6443: true, 8443: true, 8444: true, 9443: true, 9444: true, 10443: true,
	}
)

// CollectTLSCerts inspects X.509 certificates passively from web server configs / served PEM files
// and optionally via fast read-only local loopback TLS handshakes on discovered TLS ports.
func CollectTLSCerts(procs []model.ProcessInfo, enableLoopbackProbe bool) []model.TLSCertInfo {
	var certs []model.TLSCertInfo
	seen := map[string]bool{}
	now := time.Now().UTC()

	addCert := func(c model.TLSCertInfo) {
		key := fmt.Sprintf("%s|%d|%s|%s", c.SubjectCN, c.Port, c.NotAfter, c.ServedDir)
		if seen[key] {
			return
		}
		seen[key] = true
		certs = append(certs, c)
	}

	probedPorts := map[uint32]bool{}
	for _, p := range procs {
		// 1. Passive Nginx / Apache SSL certificate file inspection (zero network packets)
		if p.Runtime == "nginx" || p.Runtime == "apache" {
			for _, certPath := range findWebServerCertPaths(p.Runtime, p.Cmdline) {
				if ci, ok := ParsePEMCertFile(certPath, p.Runtime+"-config", 443, p.Name, p.ServedDir, now); ok {
					addCert(ci)
				}
			}
		}

		// 2. Passive PEM cert files inside served directory (top-level or certs/ssl subdir, max 3 files)
		if p.ServedDir != "" && dirExists(p.ServedDir) {
			found := 0
			for _, pattern := range []string{"*.crt", "*.pem", "certs/*.crt", "certs/*.pem", "ssl/*.crt", "ssl/*.pem"} {
				matches, _ := filepath.Glob(filepath.Join(p.ServedDir, pattern))
				for _, m := range matches {
					if found >= 3 {
						break
					}
					lower := strings.ToLower(filepath.Base(m))
					if strings.Contains(lower, "key") {
						continue // never read private keys
					}
					if ci, ok := ParsePEMCertFile(m, "pem-file", 0, p.Name, p.ServedDir, now); ok {
						addCert(ci)
						found++
					}
				}
			}
		}

		// 3. Optional fast read-only loopback TLS handshake on known TLS ports (strictly 127.0.0.1, 800ms timeout)
		if enableLoopbackProbe {
			for _, port := range p.ListeningPorts {
				if !commonTLSPorts[port] || probedPorts[port] {
					continue
				}
				probedPorts[port] = true
				if ci, ok := ProbeLocalTLSPort("127.0.0.1", port, p.Name, p.ServedDir, now); ok {
					addCert(ci)
				}
			}
		}
	}

	return certs
}

// ParsePEMCertFile parses the leaf X.509 certificate from a PEM file on disk (never reads private keys).
func ParsePEMCertFile(path, source string, port uint32, procName, servedDir string, now time.Time) (model.TLSCertInfo, bool) {
	data, err := readFileCapped(path, 256*1024)
	if err != nil {
		return model.TLSCertInfo{}, false
	}
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		return buildTLSCertInfo(cert, port, source, procName, servedDir, now), true
	}
	return model.TLSCertInfo{}, false
}

// ProbeLocalTLSPort performs a fast read-only TLS handshake strictly against a local address to inspect the leaf cert.
func ProbeLocalTLSPort(host string, port uint32, procName, servedDir string, now time.Time) (model.TLSCertInfo, bool) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 800 * time.Millisecond}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // read-only cert observation (we want to detect expired & self-signed certs too)
	})
	if err != nil {
		return model.TLSCertInfo{}, false
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return model.TLSCertInfo{}, false
	}
	return buildTLSCertInfo(state.PeerCertificates[0], port, "loopback-tls", procName, servedDir, now), true
}

func buildTLSCertInfo(cert *x509.Certificate, port uint32, source, procName, servedDir string, now time.Time) model.TLSCertInfo {
	cn := cert.Subject.CommonName
	if cn == "" && len(cert.DNSNames) > 0 {
		cn = cert.DNSNames[0]
	}
	if cn == "" {
		cn = cert.Subject.String()
	}
	issuer := cert.Issuer.CommonName
	if issuer == "" {
		issuer = cert.Issuer.String()
	}

	daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)
	isExpired := now.After(cert.NotAfter)
	isSelfSigned := cert.Issuer.String() == cert.Subject.String()
	sigAlgo := cert.SignatureAlgorithm.String()
	weakAlgo := strings.Contains(strings.ToUpper(sigAlgo), "MD5") ||
		strings.Contains(strings.ToUpper(sigAlgo), "SHA1")

	status := "valid"
	switch {
	case isExpired:
		status = "expired"
	case daysLeft <= 14:
		status = "expiring_soon"
	case daysLeft <= 30:
		status = "warning"
	}

	return model.TLSCertInfo{
		Port:            port,
		Source:          source,
		SubjectCN:       cn,
		Issuer:          issuer,
		NotBefore:       cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:        cert.NotAfter.UTC().Format(time.RFC3339),
		DaysUntilExpiry: daysLeft,
		IsExpired:       isExpired,
		IsSelfSigned:    isSelfSigned,
		SignatureAlgo:   sigAlgo,
		WeakAlgo:        weakAlgo,
		Status:          status,
		ProcessName:     procName,
		ServedDir:       servedDir,
	}
}

func findWebServerCertPaths(rt, cmdline string) []string {
	var cfgPaths []string
	if rt == "nginx" {
		cfgPaths = append(cfgPaths, "/etc/nginx/nginx.conf")
		if globs, _ := filepath.Glob("/etc/nginx/conf.d/*.conf"); len(globs) > 0 {
			cfgPaths = append(cfgPaths, globs...)
		}
		if globs, _ := filepath.Glob("/etc/nginx/sites-enabled/*"); len(globs) > 0 {
			cfgPaths = append(cfgPaths, globs...)
		}
	} else if rt == "apache" {
		cfgPaths = append(cfgPaths, "/etc/apache2/sites-enabled/default-ssl.conf", "/etc/httpd/conf.d/ssl.conf")
	}

	// Extract explicit -c <conf> if present in cmdline
	fields := strings.Fields(cmdline)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "-c" || fields[i] == "-f" {
			cfgPaths = append([]string{fields[i+1]}, cfgPaths...)
		}
	}

	var out []string
	seen := map[string]bool{}
	re := reNginxSSLCert
	if rt == "apache" {
		re = reApacheSSLCert
	}
	for _, cfg := range cfgPaths {
		data, err := readFileCapped(cfg, 256*1024)
		if err != nil {
			continue
		}
		for _, m := range re.FindAllSubmatch(data, 10) {
			if len(m) >= 2 {
				p := strings.TrimSpace(string(m[1]))
				if p != "" && !seen[p] && fileExists(p) {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	return out
}
