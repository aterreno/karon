package model

import "time"

// Snapshot is the periodic inventory report submitted by karon-agent to karon-server.
type Snapshot struct {
	SchemaVersion string        `json:"schema_version"`
	AgentID       string        `json:"agent_id"`
	AgentVersion  string        `json:"agent_version"`
	CollectedAt   time.Time     `json:"collected_at"`
	App           AppMeta       `json:"app"`
	Host             HostInfo          `json:"host"`
	Processes        []ProcessInfo     `json:"processes"`
	TLSCerts         []TLSCertInfo     `json:"tls_certs,omitempty"`
	SecurityFindings []SecurityFinding `json:"security_findings,omitempty"`
	SBOM             CycloneDXBOM      `json:"sbom"`
	Scanner          ScannerInfo       `json:"scanner"`
}

// AppMeta holds application ownership metadata configured on the daemon.
type AppMeta struct {
	Name         string            `json:"name"`
	Environment  string            `json:"environment"`   // prod, staging, dev, uat
	Team         string            `json:"team"`          // owning team
	Owner        string            `json:"owner"`         // email or handle
	BusinessUnit string            `json:"business_unit"` // e.g., Retail Banking, Core Infra
	Criticality  string            `json:"criticality"`   // tier-1, tier-2, tier-3
	Tags         map[string]string `json:"tags,omitempty"`
}

// HostInfo captures OS, kernel, hardware, and infrastructure platform details.
type HostInfo struct {
	Hostname      string   `json:"hostname"`
	MachineID     string   `json:"machine_id"`
	OS            string   `json:"os"`             // linux, darwin
	OSName        string   `json:"os_name"`        // Ubuntu, Alpine Linux, RHEL, macOS
	OSVersion     string   `json:"os_version"`     // 22.04.4 LTS, 3.19.1, 15.2
	OSDistro      string   `json:"os_distro"`      // ubuntu, alpine, rhel, debian, macos
	KernelVersion string   `json:"kernel_version"` // 6.5.0-26-generic
	Arch          string   `json:"arch"`           // amd64, arm64
	Platform      string   `json:"platform"`       // kubernetes, docker, vmware, aws, gcp, azure, bare-metal, macos
	ContainerID   string   `json:"container_id,omitempty"`
	K8sNamespace  string   `json:"k8s_namespace,omitempty"`
	K8sPod        string   `json:"k8s_pod,omitempty"`
	K8sNode       string   `json:"k8s_node,omitempty"`
	IPAddresses   []string `json:"ip_addresses,omitempty"`
	CPUs          int      `json:"cpus"`
	MemoryMB      uint64   `json:"memory_mb"`
}

// ProcessInfo represents a discovered live runtime process and what it is serving.
type ProcessInfo struct {
	PID            int32     `json:"pid"`
	PPID           int32     `json:"ppid"`
	User           string    `json:"user"`
	Name           string    `json:"name"`
	Exe            string    `json:"exe"`
	Cmdline        string    `json:"cmdline"`
	Cwd            string    `json:"cwd"`
	ServedDir      string    `json:"served_dir"`
	Entrypoint     string    `json:"entrypoint,omitempty"`
	Runtime        string    `json:"runtime"`                   // java, kotlin, nodejs, python, go, dotnet, ruby, php, rust, bun, deno, nginx, postgres, redis
	RuntimeVersion string    `json:"runtime_version"`           // e.g. 17.0.9, 20.11.1, 3.12.2
	RuntimeDetail  string    `json:"runtime_detail,omitempty"`  // full version banner or JVM/Kotlin detail
	Framework      string    `json:"framework,omitempty"`       // Spring Boot, Next.js, Express, FastAPI, etc.
	AppName        string    `json:"app_name,omitempty"`        // optional per-process app override from path mapping
	ListeningPorts     []uint32  `json:"listening_ports,omitempty"`      // TCP ports bound by this PID
	ListeningBindings  []string  `json:"listening_bindings,omitempty"`   // Exact bind IP:port pairs (e.g. 0.0.0.0:8080, 127.0.0.1:5432)
	Exposure           string    `json:"exposure,omitempty"`             // internet, network, loopback, none
	MemoryRSSMB        float64   `json:"memory_rss_mb"`
	StartedAt          time.Time `json:"started_at,omitempty"`
	ArtifactModifiedAt time.Time `json:"artifact_modified_at,omitempty"` // Last-modified time of served JAR/package/binary ("when was this deployed?")
	IsUnmapped         bool      `json:"is_unmapped,omitempty"`          // True if host has app_mappings and this process matched none (shadow/unowned)
	GitRepo            string               `json:"git_repo,omitempty"`             // Passively discovered source repository URL (sanitized, zero credentials)
	GitCommit          string               `json:"git_commit,omitempty"`           // Passively discovered Git commit SHA (from Go buildinfo, JAR git.properties, .git/HEAD, env)
	ImageRef           string               `json:"image_ref,omitempty"`            // Optional resolved container image reference / digest when available
	ImageSpec          string               `json:"image_spec,omitempty"`           // Configured container image spec (e.g. node:20-alpine, nginx:latest) for mutable tag/digest pinning checks
	ImageSigned        *bool                `json:"image_signed,omitempty"`         // Optional Cosign/SLSA signature verification status when observed on container/pod metadata
	OutboundConns      []OutboundConnection `json:"outbound_conns,omitempty"`       // Passively observed established outbound TCP dependencies
	RedactedSecrets    int                  `json:"redacted_secrets,omitempty"`     // Count of plaintext credentials scrubbed from cmdline before leaving host
}

// OutboundConnection captures a passively observed established outbound TCP connection for live dependency mapping.
type OutboundConnection struct {
	RemoteIP   string `json:"remote_ip"`
	RemotePort uint32 `json:"remote_port"`
	RemoteHost string `json:"remote_host,omitempty"`
	Protocol   string `json:"protocol,omitempty"` // postgres, oracle, mssql, mysql, redis, kafka, rabbitmq, mongodb, db2, https, http, tcp
	State      string `json:"state,omitempty"`
}

// SecurityFinding captures a read-only runtime hardening or misconfiguration finding observed on a live workload.
type SecurityFinding struct {
	CheckID     string `json:"check_id"` // root-process, debug-port-exposed, unencrypted-datastore, privileged-container, secret-in-cmdline, plaintext-http
	Severity    string `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
	PID         int32  `json:"pid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	ServedDir   string `json:"served_dir,omitempty"`
}

// TLSCertInfo captures an observed TLS/X.509 certificate from disk config or local TLS handshake.
type TLSCertInfo struct {
	Port            uint32 `json:"port,omitempty"`
	Source          string `json:"source"` // pem-file, nginx-config, apache-config, loopback-tls
	SubjectCN       string `json:"subject_cn"`
	Issuer          string `json:"issuer"`
	NotBefore       string `json:"not_before"`
	NotAfter        string `json:"not_after"`
	DaysUntilExpiry int    `json:"days_until_expiry"`
	IsExpired       bool   `json:"is_expired"`
	IsSelfSigned    bool   `json:"is_self_signed"`
	SignatureAlgo   string `json:"signature_algo"`
	WeakAlgo        bool   `json:"weak_algo"`
	Status          string `json:"status"` // expired, expiring_soon, warning, valid
	ProcessName     string `json:"process_name,omitempty"`
	ServedDir       string `json:"served_dir,omitempty"`
}

// ScannerInfo describes which SBOM extraction engines were used by the agent.
type ScannerInfo struct {
	SyftAvailable bool     `json:"syft_available"`
	SyftVersion   string   `json:"syft_version,omitempty"`
	ScannedPaths  []string `json:"scanned_paths,omitempty"`
	DurationMS    int64    `json:"duration_ms"`
}

// --- Standard CycloneDX 1.5 SBOM ---

type CycloneDXBOM struct {
	BOMFormat    string               `json:"bomFormat"`
	SpecVersion  string               `json:"specVersion"`
	SerialNumber string               `json:"serialNumber,omitempty"`
	Version      int                  `json:"version"`
	Metadata     CycloneDXMetadata    `json:"metadata"`
	Components   []CycloneDXComponent `json:"components"`
}

type CycloneDXMetadata struct {
	Timestamp string              `json:"timestamp"`
	Tools     []CycloneDXTool     `json:"tools,omitempty"`
	Component *CycloneDXComponent `json:"component,omitempty"`
}

type CycloneDXTool struct {
	Vendor  string `json:"vendor,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type CycloneDXLicense struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type CycloneDXLicenseChoice struct {
	License    *CycloneDXLicense `json:"license,omitempty"`
	Expression string            `json:"expression,omitempty"`
}

type CycloneDXComponent struct {
	BOMRef     string                   `json:"bom-ref,omitempty"`
	Type       string                   `json:"type"` // library, framework, operating-system, application, platform
	Group      string                   `json:"group,omitempty"`
	Name       string                   `json:"name"`
	Version    string                   `json:"version"`
	PURL       string                   `json:"purl,omitempty"`
	Scope      string                   `json:"scope,omitempty"`
	Licenses   []CycloneDXLicenseChoice `json:"licenses,omitempty"`
	Properties []CycloneDXProperty      `json:"properties,omitempty"`
}

// PrimaryLicense returns the first SPDX license ID, expression, or name present on the component.
func (c CycloneDXComponent) PrimaryLicense() string {
	for _, lc := range c.Licenses {
		if lc.Expression != "" {
			return lc.Expression
		}
		if lc.License != nil {
			if lc.License.ID != "" {
				return lc.License.ID
			}
			if lc.License.Name != "" {
				return lc.License.Name
			}
		}
	}
	return c.GetProperty("karon:license")
}

// MakeLicenseChoices constructs a standard CycloneDX 1.5 licenses[] array from an SPDX string.
func MakeLicenseChoices(raw string) []CycloneDXLicenseChoice {
	if raw == "" {
		return nil
	}
	return []CycloneDXLicenseChoice{{License: &CycloneDXLicense{ID: raw}}}
}

type CycloneDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Helper to get a CycloneDX property value.
func (c CycloneDXComponent) GetProperty(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// --- Server Query / API View Models ---

type VulnerabilityRecord struct {
	ID               string   `json:"id"`                 // CVE-2024-... or GHSA-...
	Aliases          []string `json:"aliases,omitempty"`  // e.g. CVE IDs if primary is GHSA
	Severity         string   `json:"severity"`           // CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
	CVSSScore        float64  `json:"cvss_score"`
	Summary          string   `json:"summary"`
	Details          string   `json:"details,omitempty"`
	FixedVersion     string   `json:"fixed_version,omitempty"`
	Ecosystem        string   `json:"ecosystem"`
	PackageName      string   `json:"package_name"`
	InstalledVersion string   `json:"installed_version"`
	PURL             string   `json:"purl"`
	Source           string   `json:"source"` // osv.dev, grype
	IsKEV            bool     `json:"is_kev,omitempty"`
	EPSSScore        float64  `json:"epss_score,omitempty"`
	EPSSPercentile   float64  `json:"epss_percentile,omitempty"`
	References       []string `json:"references,omitempty"`
	PublishedAt      string   `json:"published_at,omitempty"`
}
