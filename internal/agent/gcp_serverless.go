package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/aterreno/karon/internal/model"
)

// GCPServerlessTarget configures agentless read-only discovery of Google Cloud Functions (v2)
// and Google Cloud Run services in a GCP project/region.
type GCPServerlessTarget struct {
	Name                string        `yaml:"name,omitempty"`
	Project             string        `yaml:"project"`
	Region              string        `yaml:"region"`                         // e.g. europe-west2, us-central1, or "-" for all
	AccessToken         string        `yaml:"access_token,omitempty"`         // Falls back to GCP_ACCESS_TOKEN or GCE/GKE metadata server
	FunctionsBaseURL    string        `yaml:"functions_base_url,omitempty"`   // Optional test/emulator override
	CloudRunBaseURL     string        `yaml:"cloudrun_base_url,omitempty"`    // Optional test/emulator override
	App                 model.AppMeta `yaml:"app"`
}

type gcpFunctionsListResp struct {
	Functions     []gcpFunction `json:"functions"`
	NextPageToken string        `json:"nextPageToken"`
}

type gcpFunction struct {
	Name        string `json:"name"`
	State       string `json:"state"`
	UpdateTime  string `json:"updateTime"`
	Environment string `json:"environment"` // GEN_1 or GEN_2
	BuildConfig struct {
		Runtime    string `json:"runtime"`    // e.g. nodejs18, python39, go121, java11, dotnet6
		EntryPoint string `json:"entryPoint"`
	} `json:"buildConfig"`
	ServiceConfig struct {
		URI             string `json:"uri"`
		AvailableMemory string `json:"availableMemory"`
	} `json:"serviceConfig"`
}

type gcpCloudRunListResp struct {
	Services      []gcpCloudRunService `json:"services"`
	NextPageToken string               `json:"nextPageToken"`
}

type gcpCloudRunService struct {
	Name                string `json:"name"`
	URI                 string `json:"uri"`
	UpdateTime          string `json:"updateTime"`
	LatestReadyRevision string `json:"latestReadyRevision"`
	Template            struct {
		Containers []struct {
			Image string `json:"image"`
		} `json:"containers"`
	} `json:"template"`
}

var reGCPRuntime = regexp.MustCompile(`^([a-zA-Z]+)(\d)(\d+)?`)

// CollectGCPServerless performs agentless read-only discovery of Google Cloud Functions & Cloud Run services.
func CollectGCPServerless(ctx context.Context, target GCPServerlessTarget, agentVersion string) (*model.Snapshot, error) {
	httpClient := &http.Client{Timeout: 25 * time.Second}
	return collectGCPServerlessWithClient(ctx, target, agentVersion, httpClient, time.Now().UTC())
}

func collectGCPServerlessWithClient(ctx context.Context, target GCPServerlessTarget, agentVersion string, httpClient *http.Client, now time.Time) (*model.Snapshot, error) {
	start := time.Now()
	project := strings.TrimSpace(firstNonEmpty(target.Project, os.Getenv("GOOGLE_CLOUD_PROJECT"), os.Getenv("GCP_PROJECT")))
	region := strings.TrimSpace(firstNonEmpty(target.Region, os.Getenv("GCP_REGION"), "-"))
	if project == "" {
		return nil, fmt.Errorf("gcp project is empty")
	}

	token := firstNonEmpty(target.AccessToken, os.Getenv("GCP_ACCESS_TOKEN"), os.Getenv("GOOGLE_OAUTH_ACCESS_TOKEN"))
	if token == "" {
		token = fetchGCPMetadataToken(ctx, httpClient)
	}

	fnBase := strings.TrimRight(firstNonEmpty(target.FunctionsBaseURL, "https://cloudfunctions.googleapis.com"), "/")
	runBase := strings.TrimRight(firstNonEmpty(target.CloudRunBaseURL, "https://run.googleapis.com"), "/")

	doGet := func(fullURL string, out any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("GET %s returned %d: %s", fullURL, resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 16*1024*1024)).Decode(out)
	}

	var procs []model.ProcessInfo
	var comps []model.CycloneDXComponent
	var scannedPaths []string
	seenComp := map[string]bool{}

	addComp := func(ctype, name, ver, purl, eco, srcDir string) {
		if seenComp[purl+"|"+srcDir] {
			return
		}
		seenComp[purl+"|"+srcDir] = true
		comps = append(comps, model.CycloneDXComponent{
			BOMRef:  purl,
			Type:    ctype,
			Name:    name,
			Version: ver,
			PURL:    purl,
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: eco},
				{Name: "karon:source_dir", Value: srcDir},
				{Name: "karon:scanner", Value: "gcp-serverless-api"},
			},
		})
	}

	// 1. Poll Google Cloud Functions v2 (with pagination via nextPageToken)
	var allFuncs []gcpFunction
	var fnErr error
	fnPageTok := ""
	for page := 0; page < 20; page++ {
		var fnResp gcpFunctionsListResp
		fnURL := fmt.Sprintf("%s/v2/projects/%s/locations/%s/functions", fnBase, project, region)
		if fnPageTok != "" {
			fnURL += "?pageToken=" + url.QueryEscape(fnPageTok)
		}
		if err := doGet(fnURL, &fnResp); err != nil {
			fnErr = err
			break
		}
		allFuncs = append(allFuncs, fnResp.Functions...)
		if fnResp.NextPageToken == "" || fnResp.NextPageToken == fnPageTok {
			break
		}
		fnPageTok = fnResp.NextPageToken
	}
	for i, fn := range allFuncs {
		shortName := path.Base(fn.Name)
		rt, rtVer := parseGCPRuntime(fn.BuildConfig.Runtime)
		modTime := parseLambdaTimestamp(fn.UpdateTime)
		served := firstNonEmpty(fn.ServiceConfig.URI, fn.Name)
		scannedPaths = append(scannedPaths, served)

		procs = append(procs, model.ProcessInfo{
			PID:                int32(4000 + i),
			PPID:               1,
			User:               "gcp-functions",
			Name:               shortName,
			Exe:                fn.BuildConfig.Runtime,
			Cmdline:            fmt.Sprintf("gcf:%s runtime=%s entry=%s mem=%s", shortName, fn.BuildConfig.Runtime, fn.BuildConfig.EntryPoint, fn.ServiceConfig.AvailableMemory),
			Cwd:                served,
			ServedDir:          served,
			Entrypoint:         firstNonEmpty(fn.BuildConfig.EntryPoint, shortName),
			Runtime:            rt,
			RuntimeVersion:     rtVer,
			RuntimeDetail:      fmt.Sprintf("Google Cloud Function %s (%s, %s)", fn.BuildConfig.Runtime, firstNonEmpty(fn.Environment, "GEN_2"), firstNonEmpty(fn.ServiceConfig.AvailableMemory, "256M")),
			Framework:          "Google Cloud Functions",
			StartedAt:          modTime,
			ArtifactModifiedAt: modTime,
			AppName:            shortName,
		})
		if rt != "" && rtVer != "" {
			addComp("platform", rt, rtVer, runtimePURL(rt, rtVer), "GCP-Cloud-Functions", served)
		}
	}

	// 2. Poll Google Cloud Run v2 services (with pagination via nextPageToken)
	var allRunSvcs []gcpCloudRunService
	var runErr error
	runPageTok := ""
	for page := 0; page < 20; page++ {
		var runResp gcpCloudRunListResp
		runURL := fmt.Sprintf("%s/v2/projects/%s/locations/%s/services", runBase, project, region)
		if runPageTok != "" {
			runURL += "?pageToken=" + url.QueryEscape(runPageTok)
		}
		if err := doGet(runURL, &runResp); err != nil {
			runErr = err
			break
		}
		allRunSvcs = append(allRunSvcs, runResp.Services...)
		if runResp.NextPageToken == "" || runResp.NextPageToken == runPageTok {
			break
		}
		runPageTok = runResp.NextPageToken
	}
	for i, svc := range allRunSvcs {
		shortName := path.Base(svc.Name)
		modTime := parseLambdaTimestamp(svc.UpdateTime)
		img := ""
		if len(svc.Template.Containers) > 0 {
			img = svc.Template.Containers[0].Image
		}
		served := firstNonEmpty(svc.URI, svc.Name)
		scannedPaths = append(scannedPaths, served)

		// Properly parse digest-pinned images (repo/svc@sha256:abc) vs tag-pinned (repo/svc:v1)
		imgRepo := img
		imgVer := "latest"
		if atIdx := strings.Index(img, "@"); atIdx > 0 {
			imgRepo = img[:atIdx]
			imgVer = img[atIdx+1:]
		} else if idx := strings.LastIndex(img, ":"); idx > strings.LastIndex(img, "/") {
			imgRepo = img[:idx]
			imgVer = img[idx+1:]
		}
		procs = append(procs, model.ProcessInfo{
			PID:                int32(4500 + i),
			PPID:               1,
			User:               "gcp-cloudrun",
			Name:               shortName,
			Exe:                img,
			Cmdline:            fmt.Sprintf("cloudrun:%s image=%s rev=%s", shortName, img, path.Base(svc.LatestReadyRevision)),
			Cwd:                served,
			ServedDir:          served,
			Entrypoint:         path.Base(img),
			Runtime:            "container",
			RuntimeVersion:     imgVer,
			RuntimeDetail:      fmt.Sprintf("Google Cloud Run (%s)", img),
			Framework:          "Google Cloud Run",
			StartedAt:          modTime,
			ArtifactModifiedAt: modTime,
			AppName:            shortName,
		})
		if img != "" {
			purl := fmt.Sprintf("pkg:oci/%s@%s", strings.ToLower(path.Base(imgRepo)), url.PathEscape(imgVer))
			addComp("container", img, imgVer, purl, "GCP-Cloud-Run", served)
		}
	}

	if fnErr != nil && runErr != nil {
		return nil, fmt.Errorf("gcp serverless discovery failed (functions: %v; cloudrun: %v)", fnErr, runErr)
	}

	appMeta := target.App
	if appMeta.Name == "" {
		appMeta.Name = firstNonEmpty(target.Name, "gcp-serverless-"+project)
	}
	if appMeta.Environment == "" {
		appMeta.Environment = "prod"
	}
	if appMeta.Team == "" {
		appMeta.Team = "cloud-platform"
	}
	if appMeta.BusinessUnit == "" {
		appMeta.BusinessUnit = "Infrastructure & Cloud"
	}
	if appMeta.Criticality == "" {
		appMeta.Criticality = "tier-1"
	}

	hostname := fmt.Sprintf("gcp-serverless-%s-%s", project, strings.ReplaceAll(region, "-", "all"))
	if region != "-" {
		hostname = fmt.Sprintf("gcp-serverless-%s-%s", project, region)
	}

	return &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "karon-" + hostname,
		AgentVersion:  agentVersion,
		CollectedAt:   now,
		App:           appMeta,
		Host: model.HostInfo{
			Hostname:      hostname,
			MachineID:     hostname,
			OS:            "linux",
			OSName:        "Google Cloud Serverless",
			OSVersion:     region,
			OSDistro:      "gcp",
			KernelVersion: "serverless",
			Arch:          "serverless",
			Platform:      "gcp-serverless",
		},
		Processes: procs,
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Version:     1,
			Components:  comps,
		},
		Scanner: model.ScannerInfo{
			SyftAvailable: false,
			SyftVersion:   "gcp-serverless-rest-api",
			ScannedPaths:  scannedPaths,
			DurationMS:    time.Since(start).Milliseconds(),
		},
	}, nil
}

// parseGCPRuntime normalizes GCP Cloud Functions runtime IDs (e.g. "nodejs18" -> "nodejs","18", "python39" -> "python","3.9", "go121" -> "go","1.21").
func parseGCPRuntime(raw string) (string, string) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "serverless", ""
	}
	switch {
	case strings.HasPrefix(s, "nodejs"):
		return "nodejs", strings.TrimPrefix(s, "nodejs")
	case strings.HasPrefix(s, "python"):
		v := strings.TrimPrefix(s, "python")
		if len(v) >= 2 && !strings.Contains(v, ".") {
			return "python", v[:1] + "." + v[1:]
		}
		return "python", v
	case strings.HasPrefix(s, "go"):
		v := strings.TrimPrefix(s, "go")
		if len(v) >= 2 && !strings.Contains(v, ".") {
			return "go", v[:1] + "." + v[1:]
		}
		return "go", v
	case strings.HasPrefix(s, "java"):
		return "java", strings.TrimPrefix(s, "java")
	case strings.HasPrefix(s, "dotnet"):
		return "dotnet", strings.TrimPrefix(s, "dotnet")
	case strings.HasPrefix(s, "ruby"):
		v := strings.TrimPrefix(s, "ruby")
		if len(v) >= 2 && !strings.Contains(v, ".") {
			return "ruby", v[:1] + "." + v[1:]
		}
		return "ruby", v
	case strings.HasPrefix(s, "php"):
		v := strings.TrimPrefix(s, "php")
		if len(v) >= 2 && !strings.Contains(v, ".") {
			return "php", v[:1] + "." + v[1:]
		}
		return "php", v
	default:
		if m := reGCPRuntime.FindStringSubmatch(s); len(m) >= 3 {
			return m[1], m[2] + m[3]
		}
		return s, ""
	}
}

func fetchGCPMetadataToken(ctx context.Context, httpClient *http.Client) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Metadata-Flavor", "Google")
	c := *httpClient
	c.Timeout = 2 * time.Second
	resp, err := c.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&tok); err == nil {
		return tok.AccessToken
	}
	return ""
}
