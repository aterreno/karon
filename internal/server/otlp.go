package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aterreno/karon/internal/version"
)

// OTLPExporter pushes Karon landscape & vulnerability telemetry as standard OpenTelemetry OTLP/HTTP JSON metrics
// to any OTel Collector, Datadog, Dynatrace, New Relic, or Grafana Cloud endpoint (zero external SDK bloat).
type OTLPExporter struct {
	Endpoint   string
	Headers    map[string]string
	HTTPClient *http.Client
}

// NewOTLPExporter constructs an OTLP/HTTP JSON metrics exporter from endpoint + comma-separated "Key=Val" headers.
func NewOTLPExporter(endpoint, rawHeaders string) *OTLPExporter {
	ep := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if ep == "" {
		return nil
	}
	if !strings.HasSuffix(ep, "/v1/metrics") {
		ep += "/v1/metrics"
	}
	if err := validateHTTPURL(ep); err != nil {
		return nil
	}
	hdrs := map[string]string{}
	for _, pair := range strings.Split(rawHeaders, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if ok && strings.TrimSpace(k) != "" {
			hdrs[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return &OTLPExporter{
		Endpoint:   ep,
		Headers:    hdrs,
		HTTPClient: newSafeOutboundHTTPClient(15 * time.Second),
	}
}

type otlpMetricsPayload struct {
	ResourceMetrics []otlpResourceMetrics `json:"resourceMetrics"`
}

type otlpResourceMetrics struct {
	Resource     otlpResource       `json:"resource"`
	ScopeMetrics []otlpScopeMetrics `json:"scopeMetrics"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes"`
}

type otlpScopeMetrics struct {
	Scope   otlpScope    `json:"scope"`
	Metrics []otlpMetric `json:"metrics"`
}

type otlpScope struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type otlpMetric struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Unit        string    `json:"unit,omitempty"`
	Gauge       otlpGauge `json:"gauge"`
}

type otlpGauge struct {
	DataPoints []otlpNumberDataPoint `json:"dataPoints"`
}

type otlpNumberDataPoint struct {
	TimeUnixNano string         `json:"timeUnixNano"`
	AsInt        string         `json:"asInt"`
	Attributes   []otlpKeyValue `json:"attributes,omitempty"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue string `json:"stringValue"`
}

// BuildOTLPPayload converts current Karon landscape, topology, and agent fleet state into an OTLP/HTTP JSON payload.
func BuildOTLPPayload(ctx context.Context, store *Store, now time.Time) ([]byte, error) {
	ov, err := store.GetOverview(ctx)
	if err != nil {
		return nil, err
	}
	topo, _ := store.GetServiceTopology(ctx)
	fleet, _ := store.ListAgentHealth(ctx)

	ts := strconv.FormatInt(now.UTC().UnixNano(), 10)
	gauge := func(name, desc string, val int, attrs ...otlpKeyValue) otlpMetric {
		return otlpMetric{
			Name:        name,
			Description: desc,
			Unit:        "1",
			Gauge: otlpGauge{
				DataPoints: []otlpNumberDataPoint{{
					TimeUnixNano: ts,
					AsInt:        strconv.Itoa(val),
					Attributes:   attrs,
				}},
			},
		}
	}

	attackPaths := 0
	if topo != nil {
		attackPaths = len(topo.AttackPaths)
	}
	agentsOnline, agentsMTLSExpiring := 0, 0
	if fleet != nil {
		agentsOnline = fleet.OnlineAgents
		agentsMTLSExpiring = fleet.MTLSExpiringSoon + fleet.MTLSExpired
	}

	metrics := []otlpMetric{
		gauge("karon.apps.total", "Total discovered live applications", ov.TotalApps),
		gauge("karon.hosts.total", "Total discovered hosts across all platforms", ov.TotalHosts),
		gauge("karon.processes.total", "Total live runtime processes observed", ov.TotalProcesses),
		gauge("karon.components.total", "Total CycloneDX 1.5 SBOM components", ov.TotalComponents),
		gauge("karon.vulnerabilities.unique", "Unique CVEs affecting running production workloads", ov.UniqueCVEs),
		gauge("karon.vulnerabilities.critical", "Critical CVE instances", ov.SeverityCounts["CRITICAL"]),
		gauge("karon.vulnerabilities.high", "High CVE instances", ov.SeverityCounts["HIGH"]),
		gauge("karon.vulnerabilities.kev", "Actively exploited CISA KEV CVEs", ov.KEVCount),
		gauge("karon.eol.processes", "Running End-of-Life runtime processes", ov.EOLProcesses),
		gauge("karon.eol.hosts", "Running End-of-Life host operating systems", ov.EOLHosts),
		gauge("karon.shadow_it.processes", "Unmapped Shadow IT processes", ov.ShadowProcesses),
		gauge("karon.posture.findings", "Runtime security posture findings", ov.PostureFindings),
		gauge("karon.tls.certs.expired", "Expired TLS certificates", ov.ExpiredCerts),
		gauge("karon.tls.certs.expiring", "TLS certificates expiring within 30 days", ov.ExpiringCerts),
		gauge("karon.licenses.high_risk", "High-risk copyleft (AGPL/GPL) dependencies", ov.HighRiskLicenses),
		gauge("karon.attack_paths.total", "Live exploitable blast-radius attack paths", attackPaths),
		gauge("karon.agents.online", "Connected healthy Karon agents", agentsOnline),
		gauge("karon.agents.mtls_expiring", "Agents with expiring or expired mTLS client certificates", agentsMTLSExpiring),
	}

	payload := otlpMetricsPayload{
		ResourceMetrics: []otlpResourceMetrics{{
			Resource: otlpResource{
				Attributes: []otlpKeyValue{
					{Key: "service.name", Value: otlpAnyValue{StringValue: "karon-server"}},
					{Key: "service.version", Value: otlpAnyValue{StringValue: version.Normalized()}},
				},
			},
			ScopeMetrics: []otlpScopeMetrics{{
				Scope:   otlpScope{Name: "github.com/aterreno/karon", Version: version.Normalized()},
				Metrics: metrics,
			}},
		}},
	}
	return json.Marshal(payload)
}

// PushOnce exports one OTLP/HTTP JSON metrics batch to the configured OpenTelemetry Collector endpoint.
func (e *OTLPExporter) PushOnce(ctx context.Context, store *Store) error {
	if e == nil || e.Endpoint == "" {
		return nil
	}
	body, err := BuildOTLPPayload(ctx, store, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("build otlp metrics: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.Headers {
		req.Header.Set(k, v)
	}
	client := e.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("otlp push to %s: %w", e.Endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("otlp collector returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}
