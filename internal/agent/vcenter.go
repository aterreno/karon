package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aterreno/karon/internal/model"
)

// VCenterTarget configures agentless read-only discovery of a VMware vCenter Server and all its ESXi hypervisors.
type VCenterTarget struct {
	Name               string        `yaml:"name"`
	URL                string        `yaml:"url"`                  // e.g. https://vcenter-dc1.corp.internal
	Username           string        `yaml:"username,omitempty"`   // Read-only vSphere user (e.g. karon-ro@vsphere.local)
	Password           string        `yaml:"password,omitempty"`
	InsecureSkipVerify bool          `yaml:"insecure_skip_verify"` // Common for internal vCenter CA certificates
	App                model.AppMeta `yaml:"app"`
}

type vcApplianceVersion struct {
	Version     string `json:"version"`
	Product     string `json:"product"`
	Build       string `json:"build"`
	Type        string `json:"type"`
	Summary     string `json:"summary"`
	Releasedate string `json:"releasedate"`
}

type vcHostSummary struct {
	Host            string `json:"host"`
	Name            string `json:"name"`
	ConnectionState string `json:"connection_state"`
	PowerState      string `json:"power_state"`
	// Optional enriched fields (from vCenter host inventory or extended endpoints)
	Version  string `json:"version,omitempty"`
	Build    string `json:"build,omitempty"`
	CPUs     int    `json:"cpu_count,omitempty"`
	MemoryMB uint64 `json:"memory_size_MiB,omitempty"`
	Cluster  string `json:"cluster,omitempty"`
}

type vcVMSummary struct {
	VM         string `json:"vm"`
	Name       string `json:"name"`
	PowerState string `json:"power_state"`
	Host       string `json:"host,omitempty"`
	CPUCount   int    `json:"cpu_count,omitempty"`
	MemoryMB   uint64 `json:"memory_size_MiB,omitempty"`
}

// CollectVCenter performs agentless read-only discovery against a VMware vCenter REST API (vSphere 6.5/6.7/7.0/8.0+)
// and emits standard Karon snapshots for the vCenter Server and every managed ESXi hypervisor host.
func CollectVCenter(ctx context.Context, target VCenterTarget, agentVersion string) ([]*model.Snapshot, error) {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: target.InsecureSkipVerify, //nolint:gosec // operator-configured for internal vCenter certs
	}
	httpClient := &http.Client{
		Timeout:   25 * time.Second,
		Transport: tr,
	}
	return collectVCenterWithClient(ctx, target, agentVersion, httpClient)
}

func collectVCenterWithClient(ctx context.Context, target VCenterTarget, agentVersion string, httpClient *http.Client) ([]*model.Snapshot, error) {
	start := time.Now()
	baseURL := strings.TrimRight(strings.TrimSpace(target.URL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("vcenter target url is empty")
	}

	// Authenticate: try modern vSphere 7.0 U2+ / 8.0 `/api/session` first, then legacy 6.5/6.7 `/rest/com/vmware/cis/session`
	sessionID, legacyAPI, err := vcLogin(ctx, httpClient, baseURL, target.Username, target.Password)
	if err != nil {
		return nil, fmt.Errorf("vcenter login (%s): %w", baseURL, err)
	}
	defer func() {
		logoutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		vcLogout(logoutCtx, httpClient, baseURL, sessionID, legacyAPI)
	}()

	vcGet := func(modernPath, legacyPath string) ([]byte, error) {
		p := modernPath
		if legacyAPI {
			p = legacyPath
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+p, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("vmware-api-session-id", sessionID)
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return nil, fmt.Errorf("GET %s returned %d: %s", p, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		return io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	}

	// 1. Fetch vCenter Server Appliance version
	var appVer vcApplianceVersion
	if body, err := vcGet("/api/appliance/system/version", "/rest/appliance/system/version"); err == nil {
		_ = decodeVCenterPayload(body, &appVer)
	}

	// 2. Fetch all ESXi hypervisor hosts
	var hosts []vcHostSummary
	if body, err := vcGet("/api/vcenter/host", "/rest/vcenter/host"); err == nil {
		_ = decodeVCenterPayload(body, &hosts)
	}

	// 3. Fetch VM inventory count (for visibility into hypervisor workload density)
	var vms []vcVMSummary
	if body, err := vcGet("/api/vcenter/vm", "/rest/vcenter/vm"); err == nil {
		_ = decodeVCenterPayload(body, &vms)
	}
	poweredOnVMs := 0
	vmsByHost := map[string]int{}
	for _, vm := range vms {
		if strings.EqualFold(vm.PowerState, "POWERED_ON") {
			poweredOnVMs++
		}
		if vm.Host != "" {
			vmsByHost[vm.Host]++
		}
	}

	vcHostname := strings.TrimSpace(target.Name)
	if vcHostname == "" {
		if u, err := url.Parse(baseURL); err == nil && u.Hostname() != "" {
			vcHostname = u.Hostname()
		}
	}
	if vcHostname == "" {
		vcHostname = "vcenter-server"
	}

	baseApp := target.App
	if baseApp.Name == "" {
		baseApp.Name = "vmware-virtualization"
	}
	if baseApp.Environment == "" {
		baseApp.Environment = "prod"
	}
	if baseApp.Team == "" {
		baseApp.Team = "infrastructure-platform"
	}
	if baseApp.BusinessUnit == "" {
		baseApp.BusinessUnit = "Infrastructure & Cloud"
	}
	if baseApp.Criticality == "" {
		baseApp.Criticality = "tier-1"
	}

	now := time.Now().UTC()
	var snapshots []*model.Snapshot

	// Emit snapshot for the vCenter Server itself
	vcVer := strings.TrimSpace(appVer.Version)
	if vcVer == "" {
		vcVer = "unknown"
	}
	vcPURL := fmt.Sprintf("pkg:generic/vmware/vcenter@%s", vcVer)
	vcSnap := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "karon-vcenter-" + strings.ToLower(vcHostname),
		AgentVersion:  agentVersion,
		CollectedAt:   now,
		App:           baseApp,
		Host: model.HostInfo{
			Hostname:      vcHostname,
			MachineID:     "vcenter-" + strings.ToLower(vcHostname),
			OS:            "linux",
			OSName:        "VMware vCenter Server",
			OSVersion:     vcVer,
			OSDistro:      "vcenter",
			KernelVersion: appVer.Build,
			Arch:          "amd64",
			Platform:      "vcenter",
			CPUs:          4,
			MemoryMB:      16384,
		},
		Processes: []model.ProcessInfo{
			{
				PID:            100,
				PPID:           1,
				User:           "vpxd",
				Name:           "vpxd",
				Exe:            "/usr/lib/vmware-vpx/vpxd",
				Cmdline:        fmt.Sprintf("vpxd (managing %d ESXi hosts, %d powered-on VMs)", len(hosts), poweredOnVMs),
				Cwd:            "/usr/lib/vmware-vpx",
				ServedDir:      "/usr/lib/vmware-vpx",
				Entrypoint:     "vpxd",
				Runtime:        "vcenter",
				RuntimeVersion: vcVer,
				RuntimeDetail:  strings.TrimSpace(fmt.Sprintf("VMware vCenter Server %s build %s (%d ESXi hosts)", vcVer, appVer.Build, len(hosts))),
				Framework:      "VMware vSphere",
				ListeningPorts: []uint32{443},
				StartedAt:      now,
			},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Version:     1,
			Components: []model.CycloneDXComponent{
				{
					BOMRef:  vcPURL,
					Type:    "operating-system",
					Name:    "VMware vCenter Server",
					Version: vcVer,
					PURL:    vcPURL,
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "VMware-vSphere"},
						{Name: "karon:source_dir", Value: "/usr/lib/vmware-vpx"},
						{Name: "karon:scanner", Value: "vcenter-api"},
					},
				},
			},
		},
		Scanner: model.ScannerInfo{
			SyftAvailable: false,
			SyftVersion:   "vcenter-rest-api",
			ScannedPaths:  []string{baseURL},
			DurationMS:    time.Since(start).Milliseconds(),
		},
	}
	snapshots = append(snapshots, vcSnap)

	// Emit a snapshot per managed ESXi hypervisor host
	for i, h := range hosts {
		hName := firstNonEmpty(h.Name, h.Host, fmt.Sprintf("esxi-host-%d", i+1))
		esxiVer := firstNonEmpty(h.Version, vcVer)
		esxiPURL := fmt.Sprintf("pkg:generic/vmware/esxi@%s", esxiVer)

		cpus := h.CPUs
		if cpus <= 0 {
			cpus = 32
		}
		memMB := h.MemoryMB
		if memMB == 0 {
			memMB = 131072
		}

		detail := fmt.Sprintf("VMware ESXi %s", esxiVer)
		if h.Build != "" {
			detail += " build " + h.Build
		}
		if h.ConnectionState != "" {
			detail += " [" + h.ConnectionState + "]"
		}
		if cnt := vmsByHost[h.Host]; cnt > 0 {
			detail += fmt.Sprintf(" (%d VMs)", cnt)
		}

		esxiSnap := &model.Snapshot{
			SchemaVersion: "1.0",
			AgentID:       "karon-esxi-" + strings.ToLower(hName),
			AgentVersion:  agentVersion,
			CollectedAt:   now,
			App:           baseApp,
			Host: model.HostInfo{
				Hostname:      hName,
				MachineID:     "esxi-" + strings.ToLower(vcHostname) + "-" + strings.ToLower(firstNonEmpty(h.Host, hName)),
				OS:            "esxi",
				OSName:        "VMware ESXi",
				OSVersion:     esxiVer,
				OSDistro:      "esxi",
				KernelVersion: h.Build,
				Arch:          "amd64",
				Platform:      "vmware-esxi",
				CPUs:          cpus,
				MemoryMB:      memMB,
			},
			Processes: []model.ProcessInfo{
				{
					PID:            200 + int32(i),
					PPID:           1,
					User:           "root",
					Name:           "hostd",
					Exe:            "/sbin/hostd",
					Cmdline:        fmt.Sprintf("ESXi Hypervisor %s (vCenter: %s)", esxiVer, vcHostname),
					Cwd:            "/vmfs/volumes",
					ServedDir:      "/vmfs/volumes",
					Entrypoint:     "hostd",
					Runtime:        "esxi",
					RuntimeVersion: esxiVer,
					RuntimeDetail:  detail,
					Framework:      "VMware ESXi Hypervisor",
					ListeningPorts: []uint32{443, 902},
					StartedAt:      now,
				},
			},
			SBOM: model.CycloneDXBOM{
				BOMFormat:   "CycloneDX",
				SpecVersion: "1.5",
				Version:     1,
				Components: []model.CycloneDXComponent{
					{
						BOMRef:  esxiPURL,
						Type:    "operating-system",
						Name:    "VMware ESXi",
						Version: esxiVer,
						PURL:    esxiPURL,
						Properties: []model.CycloneDXProperty{
							{Name: "karon:ecosystem", Value: "VMware-vSphere"},
							{Name: "karon:source_dir", Value: "/vmfs/volumes"},
							{Name: "karon:scanner", Value: "vcenter-api"},
						},
					},
				},
			},
			Scanner: model.ScannerInfo{
				SyftAvailable: false,
				SyftVersion:   "vcenter-rest-api",
				ScannedPaths:  []string{baseURL},
				DurationMS:    time.Since(start).Milliseconds(),
			},
		}
		snapshots = append(snapshots, esxiSnap)
	}

	return snapshots, nil
}

func vcLogin(ctx context.Context, httpClient *http.Client, baseURL, user, pass string) (token string, legacy bool, err error) {
	tryPost := func(path string) (string, int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, nil)
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("Accept", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return "", 0, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode >= 400 {
			return "", resp.StatusCode, fmt.Errorf("POST %s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var raw any
		if err := json.Unmarshal(body, &raw); err == nil {
			switch v := raw.(type) {
			case string:
				return v, resp.StatusCode, nil
			case map[string]any:
				if val, ok := v["value"].(string); ok {
					return val, resp.StatusCode, nil
				}
			}
		}
		return strings.Trim(strings.TrimSpace(string(body)), `"`), resp.StatusCode, nil
	}

	tok, status, err := tryPost("/api/session")
	if err == nil && tok != "" {
		return tok, false, nil
	}
	// Fallback to vSphere 6.5/6.7/7.0 U1 REST session endpoint when /api/session returns 404
	if status == http.StatusNotFound || err != nil {
		tok2, _, err2 := tryPost("/rest/com/vmware/cis/session")
		if err2 == nil && tok2 != "" {
			return tok2, true, nil
		}
		if err != nil {
			return "", false, err
		}
		return "", true, err2
	}
	return "", false, fmt.Errorf("empty vcenter session token")
}

func vcLogout(ctx context.Context, httpClient *http.Client, baseURL, sessionID string, legacy bool) {
	if sessionID == "" {
		return
	}
	path := "/api/session"
	if legacy {
		path = "/rest/com/vmware/cis/session"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, baseURL+path, nil)
	if err != nil {
		return
	}
	req.Header.Set("vmware-api-session-id", sessionID)
	resp, err := httpClient.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

// decodeVCenterPayload unmarshals both modern vSphere 7/8 direct JSON and legacy 6.5/6.7 `{"value": ...}` envelopes.
func decodeVCenterPayload(data []byte, out any) error {
	var env struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(data, &env); err == nil && len(env.Value) > 0 && string(env.Value) != "null" {
		return json.Unmarshal(env.Value, out)
	}
	return json.Unmarshal(data, out)
}
