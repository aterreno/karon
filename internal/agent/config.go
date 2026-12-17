package agent

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"gopkg.in/yaml.v3"
)

// Config configures the karon-agent daemon.
type Config struct {
	AgentID               string                 `yaml:"agent_id"`
	ServerURL             string                 `yaml:"server_url"`
	APIKey                string                 `yaml:"api_key"`
	SpoolDir              string                 `yaml:"spool_dir,omitempty"` // Optional local disk spool directory for outage resilience (max 10 gzipped snapshots)
	TLS                   TLSConfig              `yaml:"tls,omitempty"`
	Interval              time.Duration          `yaml:"interval"`
	App                   model.AppMeta          `yaml:"app"`
	Scan                  ScanConfig             `yaml:"scan"`
	AppMappings           []AppMapping           `yaml:"app_mappings"`
	ZOSMFTargets          []ZOSMFTarget          `yaml:"zosmf_targets,omitempty"`
	ZOSMFOnly             bool                   `yaml:"zosmf_only,omitempty"`
	VCenterTargets        []VCenterTarget        `yaml:"vcenter_targets,omitempty"`
	VCenterOnly           bool                   `yaml:"vcenter_only,omitempty"`
	AWSLambdaTargets      []AWSLambdaTarget      `yaml:"aws_lambda_targets,omitempty"`
	AWSLambdaOnly         bool                   `yaml:"aws_lambda_only,omitempty"`
	GCPServerlessTargets  []GCPServerlessTarget  `yaml:"gcp_serverless_targets,omitempty"`
	GCPOnly               bool                   `yaml:"gcp_only,omitempty"`
	AzureFunctionsTargets []AzureFunctionsTarget `yaml:"azure_functions_targets,omitempty"`
	AzureOnly             bool                   `yaml:"azure_only,omitempty"`
	CloudPaaSTargets      []CloudPaaSTarget      `yaml:"cloud_paas_targets,omitempty"`
	CloudPaaSOnly         bool                   `yaml:"cloud_paas_only,omitempty"`
}

// TLSConfig configures optional enterprise PKI (custom root CA and mTLS client certificate) for karon-server connections.
type TLSConfig struct {
	CACert             string `yaml:"ca_cert,omitempty"`
	ClientCert         string `yaml:"client_cert,omitempty"`
	ClientKey          string `yaml:"client_key,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty"`
}

// ZOSMFTarget configures agentless remote discovery of an IBM z/OS LPAR via z/OSMF or Zowe REST APIs.
type ZOSMFTarget struct {
	Name               string        `yaml:"name"`
	URL                string        `yaml:"url"`                  // e.g. https://zosmf.corp.internal:10443
	Username           string        `yaml:"username,omitempty"`
	Password           string        `yaml:"password,omitempty"`
	Token              string        `yaml:"token,omitempty"`      // Optional Bearer / Zowe APIML JWT
	InsecureSkipVerify bool          `yaml:"insecure_skip_verify"` // Allow internal self-signed z/OSMF certs
	App                model.AppMeta `yaml:"app"`
}

// ScanConfig tunes how processes, folders, and SBOMs are collected.
type ScanConfig struct {
	ScanOSPackages  bool     `yaml:"scan_os_packages"`
	ScanServedDirs  bool     `yaml:"scan_served_dirs"`
	ScanTLSCerts    bool     `yaml:"scan_tls_certs"`
	NetConntrack    bool     `yaml:"net_conntrack,omitempty"` // Opt-in read-only Linux /proc/net/nf_conntrack short-lived TCP flow capture
	UseSyft         bool     `yaml:"use_syft"`
	SyftPath        string   `yaml:"syft_path"`
	IncludeAllProcs bool     `yaml:"include_all_procs"` // false = only detected runtimes/services
	ExcludePaths    []string `yaml:"exclude_paths"`
	MaxSBOMDirs     int      `yaml:"max_sbom_dirs"`
}

// AppMapping lets a single daemon on a shared VM/host attribute specific folders or commands to named apps.
type AppMapping struct {
	PathPrefix  string `yaml:"path_prefix,omitempty"`
	CmdContains string `yaml:"cmd_contains,omitempty"`
	AppName     string `yaml:"app_name"`
}

// DefaultConfig returns sensible defaults suitable for immediate local or container runs.
func DefaultConfig() *Config {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown-host"
	}
	defaultAgentID := fmt.Sprintf("karon-%s", hostname)
	if nodeName := strings.TrimSpace(os.Getenv("NODE_NAME")); nodeName != "" {
		defaultAgentID = fmt.Sprintf("karon-node-%s", nodeName)
	}
	return &Config{
		AgentID:   defaultAgentID,
		ServerURL: "http://localhost:8080",
		Interval:  60 * time.Second,
		App: model.AppMeta{
			Name:        hostname,
			Environment: "dev",
			Team:        "platform",
			Owner:       "unassigned",
			Criticality: "tier-2",
		},
		Scan: ScanConfig{
			ScanOSPackages: true,
			ScanServedDirs: true,
			ScanTLSCerts:   true,
			UseSyft:        true,
			SyftPath:       "syft",
			MaxSBOMDirs:    25,
		},
	}
}

// LoadConfig reads a YAML config file (if path is non-empty) and applies env overrides.
func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %s: %w", path, err)
		}
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
		// Expand ${ENV_VAR} syntax safely across top-level & remote target credentials in agent.yaml
		cfg.APIKey = expandBracedEnv(cfg.APIKey)
		cfg.ServerURL = expandBracedEnv(cfg.ServerURL)
		for i := range cfg.ZOSMFTargets {
			cfg.ZOSMFTargets[i].URL = expandBracedEnv(cfg.ZOSMFTargets[i].URL)
			cfg.ZOSMFTargets[i].Username = expandBracedEnv(cfg.ZOSMFTargets[i].Username)
			cfg.ZOSMFTargets[i].Password = expandBracedEnv(cfg.ZOSMFTargets[i].Password)
		}
		for i := range cfg.VCenterTargets {
			cfg.VCenterTargets[i].URL = expandBracedEnv(cfg.VCenterTargets[i].URL)
			cfg.VCenterTargets[i].Username = expandBracedEnv(cfg.VCenterTargets[i].Username)
			cfg.VCenterTargets[i].Password = expandBracedEnv(cfg.VCenterTargets[i].Password)
		}
		for i := range cfg.AWSLambdaTargets {
			cfg.AWSLambdaTargets[i].AccessKeyID = expandBracedEnv(cfg.AWSLambdaTargets[i].AccessKeyID)
			cfg.AWSLambdaTargets[i].SecretAccessKey = expandBracedEnv(cfg.AWSLambdaTargets[i].SecretAccessKey)
			cfg.AWSLambdaTargets[i].SessionToken = expandBracedEnv(cfg.AWSLambdaTargets[i].SessionToken)
		}
		for i := range cfg.GCPServerlessTargets {
			cfg.GCPServerlessTargets[i].AccessToken = expandBracedEnv(cfg.GCPServerlessTargets[i].AccessToken)
		}
		for i := range cfg.AzureFunctionsTargets {
			cfg.AzureFunctionsTargets[i].AccessToken = expandBracedEnv(cfg.AzureFunctionsTargets[i].AccessToken)
		}
		for i := range cfg.CloudPaaSTargets {
			cfg.CloudPaaSTargets[i].AccessKeyID = expandBracedEnv(cfg.CloudPaaSTargets[i].AccessKeyID)
			cfg.CloudPaaSTargets[i].SecretAccessKey = expandBracedEnv(cfg.CloudPaaSTargets[i].SecretAccessKey)
			cfg.CloudPaaSTargets[i].SessionToken = expandBracedEnv(cfg.CloudPaaSTargets[i].SessionToken)
			cfg.CloudPaaSTargets[i].AccessToken = expandBracedEnv(cfg.CloudPaaSTargets[i].AccessToken)
		}
	}

	// Environment variable overrides (convenient for Docker / Kubernetes Downward API)
	if v := os.Getenv("KARON_AGENT_ID"); v != "" {
		cfg.AgentID = v
	}
	if v := os.Getenv("KARON_SERVER_URL"); v != "" {
		cfg.ServerURL = v
	}
	if v := os.Getenv("KARON_API_KEY"); v != "" {
		cfg.APIKey = v
	}
	if v := os.Getenv("KARON_CA_CERT"); v != "" {
		cfg.TLS.CACert = v
	}
	if v := os.Getenv("KARON_CLIENT_CERT"); v != "" {
		cfg.TLS.ClientCert = v
	}
	if v := os.Getenv("KARON_CLIENT_KEY"); v != "" {
		cfg.TLS.ClientKey = v
	}
	if strings.EqualFold(os.Getenv("KARON_TLS_INSECURE"), "true") || os.Getenv("KARON_TLS_INSECURE") == "1" {
		cfg.TLS.InsecureSkipVerify = true
	}
	if v := os.Getenv("KARON_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.Interval = d
		}
	}
	if v := os.Getenv("KARON_APP_NAME"); v != "" {
		cfg.App.Name = v
	}
	if v := os.Getenv("KARON_ENV"); v != "" {
		cfg.App.Environment = v
	}
	if v := os.Getenv("KARON_TEAM"); v != "" {
		cfg.App.Team = v
	}
	if v := os.Getenv("KARON_OWNER"); v != "" {
		cfg.App.Owner = v
	}
	if v := os.Getenv("KARON_BUSINESS_UNIT"); v != "" {
		cfg.App.BusinessUnit = v
	}
	if v := os.Getenv("KARON_CRITICALITY"); v != "" {
		cfg.App.Criticality = v
	}
	if v := strings.TrimSpace(os.Getenv("KARON_SPOOL_DIR")); v != "" {
		cfg.SpoolDir = v
	}
	if strings.EqualFold(os.Getenv("KARON_NET_CONNTRACK"), "true") || os.Getenv("KARON_NET_CONNTRACK") == "1" {
		cfg.Scan.NetConntrack = true
	}
	if v := strings.TrimSpace(os.Getenv("KARON_ZOSMF_URL")); v != "" {
		zosApp := cfg.App
		if zName := strings.TrimSpace(os.Getenv("KARON_ZOSMF_APP_NAME")); zName != "" {
			zosApp.Name = zName
		}
		target := ZOSMFTarget{
			Name:               zosApp.Name,
			URL:                v,
			Username:           os.Getenv("KARON_ZOSMF_USER"),
			Password:           os.Getenv("KARON_ZOSMF_PASSWORD"),
			Token:              os.Getenv("KARON_ZOSMF_TOKEN"),
			InsecureSkipVerify: strings.EqualFold(os.Getenv("KARON_ZOSMF_INSECURE"), "true") || os.Getenv("KARON_ZOSMF_INSECURE") == "1",
			App:                zosApp,
		}
		cfg.ZOSMFTargets = append(cfg.ZOSMFTargets, target)
	}
	if strings.EqualFold(os.Getenv("KARON_ZOSMF_ONLY"), "true") || os.Getenv("KARON_ZOSMF_ONLY") == "1" {
		cfg.ZOSMFOnly = true
	}
	if v := strings.TrimSpace(os.Getenv("KARON_VCENTER_URL")); v != "" {
		vcApp := cfg.App
		if vcName := strings.TrimSpace(os.Getenv("KARON_VCENTER_APP_NAME")); vcName != "" {
			vcApp.Name = vcName
		}
		cfg.VCenterTargets = append(cfg.VCenterTargets, VCenterTarget{
			Name:               vcApp.Name,
			URL:                v,
			Username:           os.Getenv("KARON_VCENTER_USER"),
			Password:           os.Getenv("KARON_VCENTER_PASSWORD"),
			InsecureSkipVerify: strings.EqualFold(os.Getenv("KARON_VCENTER_INSECURE"), "true") || os.Getenv("KARON_VCENTER_INSECURE") == "1",
			App:                vcApp,
		})
	}
	if strings.EqualFold(os.Getenv("KARON_VCENTER_ONLY"), "true") || os.Getenv("KARON_VCENTER_ONLY") == "1" {
		cfg.VCenterOnly = true
	}
	if v := strings.TrimSpace(os.Getenv("KARON_AWS_LAMBDA_REGIONS")); v != "" {
		for _, reg := range strings.Split(v, ",") {
			reg = strings.TrimSpace(reg)
			if reg == "" {
				continue
			}
			cfg.AWSLambdaTargets = append(cfg.AWSLambdaTargets, AWSLambdaTarget{
				Region:      reg,
				EndpointURL: os.Getenv("KARON_AWS_LAMBDA_ENDPOINT"),
				App:         cfg.App,
			})
		}
	}
	if strings.EqualFold(os.Getenv("KARON_AWS_LAMBDA_ONLY"), "true") || os.Getenv("KARON_AWS_LAMBDA_ONLY") == "1" {
		cfg.AWSLambdaOnly = true
	}
	if proj := strings.TrimSpace(os.Getenv("KARON_GCP_PROJECT")); proj != "" {
		regions := strings.TrimSpace(os.Getenv("KARON_GCP_REGIONS"))
		if regions == "" {
			regions = "-"
		}
		for _, reg := range strings.Split(regions, ",") {
			reg = strings.TrimSpace(reg)
			if reg == "" {
				continue
			}
			cfg.GCPServerlessTargets = append(cfg.GCPServerlessTargets, GCPServerlessTarget{
				Project:     proj,
				Region:      reg,
				AccessToken: os.Getenv("GCP_ACCESS_TOKEN"),
				App:         cfg.App,
			})
		}
	}
	if strings.EqualFold(os.Getenv("KARON_GCP_ONLY"), "true") || os.Getenv("KARON_GCP_ONLY") == "1" {
		cfg.GCPOnly = true
	}
	if sub := strings.TrimSpace(os.Getenv("KARON_AZURE_SUBSCRIPTION_ID")); sub != "" {
		cfg.AzureFunctionsTargets = append(cfg.AzureFunctionsTargets, AzureFunctionsTarget{
			SubscriptionID: sub,
			AccessToken:    os.Getenv("AZURE_ACCESS_TOKEN"),
			App:            cfg.App,
		})
	}
	if strings.EqualFold(os.Getenv("KARON_AZURE_ONLY"), "true") || os.Getenv("KARON_AZURE_ONLY") == "1" {
		cfg.AzureOnly = true
	}
	if v := strings.TrimSpace(os.Getenv("KARON_AWS_PAAS_REGIONS")); v != "" {
		for _, reg := range strings.Split(v, ",") {
			if reg = strings.TrimSpace(reg); reg != "" {
				cfg.CloudPaaSTargets = append(cfg.CloudPaaSTargets, CloudPaaSTarget{Provider: "aws", Region: reg, App: cfg.App})
			}
		}
	}
	if proj := strings.TrimSpace(os.Getenv("KARON_GCP_PAAS_PROJECT")); proj != "" {
		reg := firstNonEmpty(os.Getenv("KARON_GCP_PAAS_REGION"), "-")
		cfg.CloudPaaSTargets = append(cfg.CloudPaaSTargets, CloudPaaSTarget{Provider: "gcp", Project: proj, Region: reg, AccessToken: os.Getenv("GCP_ACCESS_TOKEN"), App: cfg.App})
	}
	if sub := strings.TrimSpace(os.Getenv("KARON_AZURE_PAAS_SUBSCRIPTION_ID")); sub != "" {
		cfg.CloudPaaSTargets = append(cfg.CloudPaaSTargets, CloudPaaSTarget{Provider: "azure", SubscriptionID: sub, AccessToken: os.Getenv("AZURE_ACCESS_TOKEN"), App: cfg.App})
	}
	if strings.EqualFold(os.Getenv("KARON_CLOUD_PAAS_ONLY"), "true") || os.Getenv("KARON_CLOUD_PAAS_ONLY") == "1" {
		cfg.CloudPaaSOnly = true
	}

	if cfg.Interval <= 0 {
		cfg.Interval = 60 * time.Second
	}
	if cfg.Scan.MaxSBOMDirs <= 0 {
		cfg.Scan.MaxSBOMDirs = 25
	}
	if cfg.Scan.SyftPath == "" {
		cfg.Scan.SyftPath = "syft"
	}
	cfg.ServerURL = strings.TrimRight(cfg.ServerURL, "/")

	return cfg, nil
}

// expandBracedEnv expands ${VAR} references without disturbing literal $ characters in passwords.
func expandBracedEnv(s string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); {
		if i+2 < len(s) && s[i] == '$' && s[i+1] == '{' {
			if end := strings.IndexByte(s[i+2:], '}'); end > 0 {
				key := s[i+2 : i+2+end]
				out.WriteString(os.Getenv(key))
				i = i + 2 + end + 1
				continue
			}
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// ResolveAppName matches a process's served directory or cmdline against configured app mappings.
func (c *Config) ResolveAppName(servedDir, cmdline string) string {
	name, _ := c.ResolveAppMapping(servedDir, cmdline)
	return name
}

// ResolveAppMapping returns the attributed application name and whether it matched an explicit mapping rule.
func (c *Config) ResolveAppMapping(servedDir, cmdline string) (string, bool) {
	for _, m := range c.AppMappings {
		if m.PathPrefix != "" && strings.HasPrefix(servedDir, m.PathPrefix) {
			return m.AppName, true
		}
		if m.CmdContains != "" && strings.Contains(cmdline, m.CmdContains) {
			return m.AppName, true
		}
	}
	return c.App.Name, false
}
