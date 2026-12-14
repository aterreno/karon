package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const defaultCISAKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// KEVCatalog tracks CISA Known Exploited Vulnerabilities (actively exploited in the wild).
// Includes curated offline high-impact CVEs and refreshes live from CISA's free JSON catalog when online.
type KEVCatalog struct {
	mu          sync.RWMutex
	cves        map[string]bool
	lastRefresh time.Time
	feedURL     string
}

func NewKEVCatalog() *KEVCatalog {
	seed := map[string]bool{
		"CVE-2021-44228": true, // Apache Log4j2 (Log4Shell)
		"CVE-2021-45046": true, // Apache Log4j2
		"CVE-2022-22965": true, // Spring Framework (Spring4Shell)
		"CVE-2022-22963": true, // Spring Cloud Function
		"CVE-2023-44487": true, // HTTP/2 Rapid Reset (Netty / Go / Nginx / Envoy)
		"CVE-2023-38545": true, // curl SOCKS5 heap overflow
		"CVE-2023-4863":  true, // libwebp heap overflow
		"CVE-2024-21626": true, // runc container escape
		"CVE-2024-21762": true, // FortiOS RCE
		"CVE-2024-3400":  true, // PAN-OS RCE
		"CVE-2024-4577":  true, // PHP CGI argument injection
		"CVE-2023-22515": true, // Confluence privilege escalation
		"CVE-2022-41040": true, // Exchange ProxyNotShell
		"CVE-2021-26855": true, // Exchange ProxyLogon
		"CVE-2020-1472":  true, // Zerologon
		"CVE-2019-0708":  true, // BlueKeep
		"CVE-2017-5638":  true, // Apache Struts2
	}
	return &KEVCatalog{
		cves:    seed,
		feedURL: defaultCISAKEVURL,
	}
}

// IsKEV reports whether the CVE ID or any of its aliases is in the CISA KEV catalog.
func (k *KEVCatalog) IsKEV(id string, aliases []string) bool {
	if k == nil {
		return false
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.cves[strings.ToUpper(strings.TrimSpace(id))] {
		return true
	}
	for _, a := range aliases {
		if k.cves[strings.ToUpper(strings.TrimSpace(a))] {
			return true
		}
	}
	return false
}

// Refresh fetches the latest CISA KEV JSON catalog (at most once every 12h unless forced).
func (k *KEVCatalog) Refresh(ctx context.Context, client *http.Client) (int, error) {
	k.mu.RLock()
	url := k.feedURL
	fresh := !k.lastRefresh.IsZero() && time.Since(k.lastRefresh) < 12*time.Hour
	count := len(k.cves)
	k.mu.RUnlock()
	if fresh || url == "" {
		return count, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return count, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return count, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return count, nil
	}

	var feed struct {
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&feed); err != nil {
		return count, err
	}

	k.mu.Lock()
	for _, v := range feed.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if id != "" {
			k.cves[id] = true
		}
	}
	k.lastRefresh = time.Now().UTC()
	total := len(k.cves)
	k.mu.Unlock()
	return total, nil
}
