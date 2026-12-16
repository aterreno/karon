package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

type zosmfInfoResp struct {
	ZOSVersion       string `json:"zos_version"`
	ZOSHostname      string `json:"zos_hostname"`
	ZOSMFHostname    string `json:"zosmf_hostname"`
	ZOSMFFullVersion string `json:"zosmf_full_version"`
	LPARName         string `json:"lpar_name,omitempty"`
	CPUs             int    `json:"cpus,omitempty"`
	MemoryMB         uint64 `json:"memory_mb,omitempty"`
}

type zosmfJob struct {
	JobName    string `json:"jobname"`
	JobID      string `json:"jobid"`
	Owner      string `json:"owner"`
	Type       string `json:"type"`   // STC, JOB, TSU
	Status     string `json:"status"` // ACTIVE, OUTPUT, INPUT
	Subsystem  string `json:"subsystem"`
	ExecSystem string `json:"exec-system"`
	// Optional enriched fields (e.g. from Zowe plugins or local z/OSMF simulators)
	Runtime        string `json:"runtime,omitempty"`
	RuntimeVersion string `json:"runtime_version,omitempty"`
	Framework      string `json:"framework,omitempty"`
	ServedDir      string `json:"served_dir,omitempty"`
	DeployedAt     string `json:"deployed_at,omitempty"`
	ListeningPort  uint32 `json:"listening_port,omitempty"`
}

type zosmfSWIResp struct {
	SWIList []zosmfSWI `json:"swilist"`
}

type zosmfSWI struct {
	Name        string         `json:"name"`
	System      string         `json:"system"`
	Description string         `json:"description"`
	Products    []zosmfProduct `json:"products,omitempty"`
}

type zosmfProduct struct {
	ProdName  string `json:"prodname"`
	ProdID    string `json:"prodid"`
	Version   string `json:"version"`
	PURL      string `json:"purl,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	SourceDir string `json:"source_dir,omitempty"`
}

// CollectZOSMF performs agentless read-only discovery against an IBM z/OSMF or Zowe REST API endpoint
// and returns a standard Karon Snapshot with Platform="ibm-zos" and Arch="s390x".
func CollectZOSMF(ctx context.Context, target ZOSMFTarget, agentVersion string) (*model.Snapshot, error) {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: target.InsecureSkipVerify, //nolint:gosec // operator-configured for internal self-signed z/OSMF certs
	}
	httpClient := &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
	}
	return collectZOSMFWithClient(ctx, target, agentVersion, httpClient)
}

func collectZOSMFWithClient(ctx context.Context, target ZOSMFTarget, agentVersion string, httpClient *http.Client) (*model.Snapshot, error) {
	start := time.Now()
	baseURL := strings.TrimRight(strings.TrimSpace(target.URL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("zosmf target url is empty")
	}

	doGet := func(path string, out any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("X-CSRF-ZOSMF-HEADER", "true")
		if target.Token != "" {
			req.Header.Set("Authorization", "Bearer "+target.Token)
		} else if target.Username != "" {
			req.SetBasicAuth(target.Username, target.Password)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("GET %s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		limited := io.LimitReader(resp.Body, 16*1024*1024)
		return json.NewDecoder(limited).Decode(out)
	}

	// 1. Fetch z/OSMF system info
	var info zosmfInfoResp
	if err := doGet("/zosmf/info", &info); err != nil {
		return nil, fmt.Errorf("zosmf info (%s): %w", baseURL, err)
	}

	zosVer := normalizeZOSVersion(info.ZOSVersion)
	hostname := firstNonEmpty(info.ZOSHostname, info.ZOSMFHostname, target.Name, "zos-lpar")
	lpar := firstNonEmpty(info.LPARName, hostname)

	hostInfo := model.HostInfo{
		Hostname:      hostname,
		MachineID:     "zos-" + strings.ToLower(lpar),
		OS:            "z/OS",
		OSName:        "IBM z/OS",
		OSVersion:     zosVer,
		OSDistro:      "zos",
		KernelVersion: info.ZOSVersion,
		Arch:          "s390x",
		Platform:      "ibm-zos",
		CPUs:          info.CPUs,
		MemoryMB:      info.MemoryMB,
	}
	if hostInfo.CPUs <= 0 {
		hostInfo.CPUs = 4
	}

	// 2. Fetch active started tasks & batch jobs
	var jobs []zosmfJob
	_ = doGet("/zosmf/restjobs/jobs?owner=*&status=ACTIVE", &jobs)

	var procs []model.ProcessInfo
	var scannedPaths []string
	seenPaths := map[string]bool{}

	for idx, j := range jobs {
		rt, rtVer, fw, defaultDir := classifyZOSJob(j)
		if rt == "" {
			continue
		}
		served := firstNonEmpty(j.ServedDir, defaultDir)
		if served != "" && !seenPaths[served] {
			seenPaths[served] = true
			scannedPaths = append(scannedPaths, served)
		}

		pid := int32(1000 + idx)
		if parsed := parseNumericSuffix(j.JobID); parsed > 0 {
			pid = int32(parsed)
		}

		var ports []uint32
		if j.ListeningPort > 0 {
			ports = []uint32{j.ListeningPort}
		}

		var artMod time.Time
		if j.DeployedAt != "" {
			if t, err := time.Parse(time.RFC3339, j.DeployedAt); err == nil {
				artMod = t
			} else if t, err := time.Parse("2006-01-02", j.DeployedAt); err == nil {
				artMod = t
			}
		}

		detail := fmt.Sprintf("%s %s (%s %s)", rt, rtVer, j.JobName, j.JobID)
		if j.ExecSystem != "" {
			detail += " on " + j.ExecSystem
		}

		procs = append(procs, model.ProcessInfo{
			PID:                pid,
			PPID:               1,
			User:               firstNonEmpty(j.Owner, "IBMUSER"),
			Name:               j.JobName,
			Exe:                firstNonEmpty(j.Type, "STC"),
			Cmdline:            fmt.Sprintf("%s %s (%s/%s)", firstNonEmpty(j.Type, "STC"), j.JobName, j.JobID, firstNonEmpty(j.Subsystem, "JES2")),
			Cwd:                served,
			ServedDir:          served,
			Entrypoint:         j.JobName,
			Runtime:            rt,
			RuntimeVersion:     rtVer,
			RuntimeDetail:      strings.TrimSpace(detail),
			Framework:          fw,
			ListeningPorts:     ports,
			StartedAt:          time.Now().UTC(),
			ArtifactModifiedAt: artMod,
		})
	}

	// 3. Fetch SMP/E Software Instances via z/OSMF Software Management API (optional / RBAC-gated)
	var swiResp zosmfSWIResp
	var components []model.CycloneDXComponent
	seenPURL := map[string]bool{}

	addComp := func(ctype, name, ver, purl, eco, srcDir string) {
		if purl == "" {
			slug := strings.ToLower(strings.ReplaceAll(name, " ", "-"))
			purl = fmt.Sprintf("pkg:generic/ibm/%s@%s", slug, ver)
		}
		if seenPURL[purl] {
			return
		}
		seenPURL[purl] = true
		components = append(components, model.CycloneDXComponent{
			BOMRef:  purl,
			Type:    ctype,
			Name:    name,
			Version: ver,
			PURL:    purl,
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: firstNonEmpty(eco, "IBM-SMP/E")},
				{Name: "karon:source_dir", Value: srcDir},
				{Name: "karon:scanner", Value: "zosmf-api"},
			},
		})
	}

	// Always include the base z/OS operating system component
	if zosVer != "" {
		addComp("operating-system", "IBM z/OS", zosVer, fmt.Sprintf("pkg:generic/ibm/zos@%s", zosVer), "IBM-zOS", "SYS1.NUCLEUS")
	}

	if err := doGet("/zosmf/swmgmt/swi", &swiResp); err == nil {
		for _, swi := range swiResp.SWIList {
			for _, p := range swi.Products {
				ctype := "library"
				if strings.EqualFold(p.Ecosystem, "IBM-zOS") || strings.Contains(strings.ToLower(p.ProdName), "z/os") {
					ctype = "operating-system"
				}
				addComp(ctype, p.ProdName, p.Version, p.PURL, p.Ecosystem, firstNonEmpty(p.SourceDir, swi.Name))
			}
		}
	}

	appMeta := target.App
	if appMeta.Name == "" {
		appMeta.Name = firstNonEmpty(target.Name, strings.ToLower(lpar))
	}
	if appMeta.Environment == "" {
		appMeta.Environment = "prod"
	}
	if appMeta.Team == "" {
		appMeta.Team = "mainframe-platform"
	}
	if appMeta.BusinessUnit == "" {
		appMeta.BusinessUnit = "Core Operations"
	}
	if appMeta.Criticality == "" {
		appMeta.Criticality = "tier-1"
	}

	return &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "karon-zosmf-" + strings.ToLower(lpar),
		AgentVersion:  agentVersion,
		CollectedAt:   time.Now().UTC(),
		App:           appMeta,
		Host:          hostInfo,
		Processes:     procs,
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Version:     1,
			Components:  components,
		},
		Scanner: model.ScannerInfo{
			SyftAvailable: false,
			SyftVersion:   "zosmf-rest-api",
			ScannedPaths:  scannedPaths,
			DurationMS:    time.Since(start).Milliseconds(),
		},
	}, nil
}

// normalizeZOSVersion maps IBM z/OSMF zos_version codes (e.g. "04.28.00" -> "2.4", "04.29.00" -> "2.5", "04.30.00" -> "3.1").
func normalizeZOSVersion(raw string) string {
	s := strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(s, "04.26"):
		return "2.2"
	case strings.HasPrefix(s, "04.27"):
		return "2.3"
	case strings.HasPrefix(s, "04.28"):
		return "2.4"
	case strings.HasPrefix(s, "04.29"):
		return "2.5"
	case strings.HasPrefix(s, "04.30"):
		return "3.1"
	case strings.HasPrefix(s, "04.31"):
		return "3.2"
	default:
		return strings.TrimPrefix(strings.ToLower(s), "v")
	}
}

func classifyZOSJob(j zosmfJob) (runtimeName, version, framework, defaultDir string) {
	if j.Runtime != "" {
		return strings.ToLower(j.Runtime), j.RuntimeVersion, j.Framework, j.ServedDir
	}
	name := strings.ToUpper(strings.TrimSpace(j.JobName))
	switch {
	case strings.HasPrefix(name, "CICS") || strings.HasPrefix(name, "DFH"):
		return "cics", "5.6", "CICS Transaction Server", "SYS1.CICS.LOADLIB"
	case strings.HasPrefix(name, "DB2") || strings.HasPrefix(name, "DSN"):
		return "db2", "12.1", "IBM Db2 for z/OS", "DSN1.SDSNLOAD"
	case strings.HasPrefix(name, "CSQ") || strings.HasPrefix(name, "MQ") || strings.HasSuffix(name, "CHIN"):
		return "ibm-mq", "9.3", "IBM MQ for z/OS", "CSQ9.SCSQAUTH"
	case strings.HasPrefix(name, "IMS") || strings.HasPrefix(name, "DFS"):
		return "ims", "15.3", "IBM IMS", "IMS.SDFSRESL"
	case strings.HasPrefix(name, "COB") || strings.Contains(name, "LEDGER") || strings.Contains(name, "BATCH"):
		return "cobol", "6.3", "IBM Enterprise COBOL", "PROD.COBOL.LOADLIB"
	case strings.HasPrefix(name, "BBG") || strings.HasPrefix(name, "WLP") || strings.HasPrefix(name, "WAS") || strings.HasPrefix(name, "JVM"):
		return "java", "11.0", "WebSphere Liberty on z/OS", "/u/liberty/servers"
	case strings.HasPrefix(name, "ZWE"):
		return "zowe", "2.18", "Open Mainframe Zowe", "/usr/lpp/zowe"
	case strings.HasPrefix(name, "BAQ"):
		return "java", "17.0", "z/OS Connect", "/var/zosconnect"
	default:
		return "", "", "", ""
	}
}

func parseNumericSuffix(s string) int {
	var digits strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		}
	}
	if digits.Len() == 0 {
		return 0
	}
	n, _ := strconv.Atoi(digits.String())
	return n
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
