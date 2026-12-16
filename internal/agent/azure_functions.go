package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

// AzureFunctionsTarget configures agentless read-only discovery of Azure Functions & App Service apps
// in an Azure subscription using ARM REST APIs.
type AzureFunctionsTarget struct {
	Name           string        `yaml:"name,omitempty"`
	SubscriptionID string        `yaml:"subscription_id"`
	AccessToken    string        `yaml:"access_token,omitempty"` // Falls back to AZURE_ACCESS_TOKEN or Azure Managed Identity IMDS
	EndpointURL    string        `yaml:"endpoint_url,omitempty"` // Optional override (Azure Gov / test mock)
	App            model.AppMeta `yaml:"app"`
}

type azureSitesListResp struct {
	Value    []azureSite `json:"value"`
	NextLink string      `json:"nextLink"`
}

type azureSite struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`     // e.g. "functionapp,linux", "functionapp", "app,linux"
	Location   string `json:"location"` // e.g. "UK South"
	Properties struct {
		State               string `json:"state"`
		DefaultHostName     string `json:"defaultHostName"`
		LastModifiedTimeUtc string `json:"lastModifiedTimeUtc"`
		SiteConfig          struct {
			LinuxFxVersion      string `json:"linuxFxVersion"` // e.g. "NODE|18-lts", "PYTHON|3.9", "DOTNET-ISOLATED|6.0", "JAVA|11-java11"
			NetFrameworkVersion string `json:"netFrameworkVersion"`
			JavaVersion         string `json:"javaVersion"`
			NodeVersion         string `json:"nodeVersion"`
			PythonVersion       string `json:"pythonVersion"`
			PHPVersion          string `json:"phpVersion"`
		} `json:"siteConfig"`
	} `json:"properties"`
}

// CollectAzureFunctions performs agentless read-only discovery of Azure Functions & App Service apps in a subscription.
func CollectAzureFunctions(ctx context.Context, target AzureFunctionsTarget, agentVersion string) (*model.Snapshot, error) {
	httpClient := &http.Client{Timeout: 25 * time.Second}
	return collectAzureFunctionsWithClient(ctx, target, agentVersion, httpClient, time.Now().UTC())
}

func collectAzureFunctionsWithClient(ctx context.Context, target AzureFunctionsTarget, agentVersion string, httpClient *http.Client, now time.Time) (*model.Snapshot, error) {
	start := time.Now()
	subID := strings.TrimSpace(firstNonEmpty(target.SubscriptionID, os.Getenv("AZURE_SUBSCRIPTION_ID")))
	if subID == "" {
		return nil, fmt.Errorf("azure subscription_id is empty")
	}

	token := firstNonEmpty(target.AccessToken, os.Getenv("AZURE_ACCESS_TOKEN"))
	if token == "" {
		token = fetchAzureIMDSToken(ctx, httpClient)
	}

	baseURL := strings.TrimRight(firstNonEmpty(target.EndpointURL, "https://management.azure.com"), "/")
	nextURL := fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.Web/sites?api-version=2023-12-01", baseURL, subID)

	var allSites []azureSite
	for page := 0; page < 50 && nextURL != ""; page++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, nextURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("azure list sites (%s): %w", subID, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("azure ARM returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var out azureSitesListResp
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("decode azure sites response: %w", err)
		}
		allSites = append(allSites, out.Value...)
		nextURL = out.NextLink
	}

	var procs []model.ProcessInfo
	var comps []model.CycloneDXComponent
	var scannedPaths []string
	seenComp := map[string]bool{}

	for i, s := range allSites {
		rt, rtVer, rawStack := parseAzureSiteRuntime(s)
		modTime := parseLambdaTimestamp(s.Properties.LastModifiedTimeUtc)
		served := firstNonEmpty(s.ID, s.Properties.DefaultHostName)
		scannedPaths = append(scannedPaths, served)

		fw := "Azure App Service"
		if strings.Contains(strings.ToLower(s.Kind), "functionapp") {
			fw = "Azure Functions"
		}

		procs = append(procs, model.ProcessInfo{
			PID:                int32(5000 + i),
			PPID:               1,
			User:               "azure-app",
			Name:               s.Name,
			Exe:                firstNonEmpty(rawStack, s.Kind),
			Cmdline:            fmt.Sprintf("azure:%s kind=%s stack=%s region=%s", s.Name, s.Kind, firstNonEmpty(rawStack, "default"), s.Location),
			Cwd:                served,
			ServedDir:          served,
			Entrypoint:         firstNonEmpty(s.Properties.DefaultHostName, s.Name),
			Runtime:            rt,
			RuntimeVersion:     rtVer,
			RuntimeDetail:      fmt.Sprintf("%s (%s, %s, %s)", fw, firstNonEmpty(rawStack, s.Kind), s.Location, firstNonEmpty(s.Properties.State, "Running")),
			Framework:          fw,
			StartedAt:          modTime,
			ArtifactModifiedAt: modTime,
			AppName:            s.Name,
		})

		if rt != "" && rtVer != "" {
			purl := runtimePURL(rt, rtVer)
			if !seenComp[purl+"|"+served] {
				seenComp[purl+"|"+served] = true
				comps = append(comps, model.CycloneDXComponent{
					BOMRef:  purl,
					Type:    "platform",
					Name:    rt,
					Version: rtVer,
					PURL:    purl,
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "Azure-Functions"},
						{Name: "karon:source_dir", Value: served},
						{Name: "karon:scanner", Value: "azure-arm-api"},
					},
				})
			}
		}
	}

	appMeta := target.App
	if appMeta.Name == "" {
		appMeta.Name = firstNonEmpty(target.Name, "azure-functions-"+shortSub(subID))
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

	hostname := "azure-functions-" + shortSub(subID)
	return &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "karon-" + hostname,
		AgentVersion:  agentVersion,
		CollectedAt:   now,
		App:           appMeta,
		Host: model.HostInfo{
			Hostname:      hostname,
			MachineID:     "azure-sub-" + strings.ToLower(subID),
			OS:            "linux",
			OSName:        "Azure Functions / App Service",
			OSVersion:     shortSub(subID),
			OSDistro:      "azure",
			KernelVersion: "serverless",
			Arch:          "serverless",
			Platform:      "azure-functions",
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
			SyftVersion:   "azure-arm-rest-api",
			ScannedPaths:  scannedPaths,
			DurationMS:    time.Since(start).Milliseconds(),
		},
	}, nil
}

// parseAzureSiteRuntime extracts normalized runtime + version from Azure linuxFxVersion (e.g. "NODE|18-lts", "DOTNET-ISOLATED|6.0", "PYTHON|3.9").
func parseAzureSiteRuntime(s azureSite) (runtimeName, version, rawStack string) {
	fx := strings.TrimSpace(s.Properties.SiteConfig.LinuxFxVersion)
	if fx != "" {
		rawStack = fx
		parts := strings.SplitN(fx, "|", 2)
		if len(parts) == 2 {
			stack := strings.ToUpper(strings.TrimSpace(parts[0]))
			ver := strings.TrimSpace(parts[1])
			ver = strings.TrimSuffix(strings.ToLower(ver), "-lts")
			if dash := strings.Index(ver, "-"); dash > 0 && stack != "DOCKER" {
				ver = ver[:dash]
			}
			switch {
			case stack == "NODE":
				return "nodejs", ver, rawStack
			case stack == "PYTHON":
				return "python", ver, rawStack
			case strings.HasPrefix(stack, "DOTNET"):
				return "dotnet", ver, rawStack
			case stack == "JAVA":
				return "java", ver, rawStack
			case stack == "PHP":
				return "php", ver, rawStack
			case stack == "RUBY":
				return "ruby", ver, rawStack
			case stack == "DOCKER":
				return "container", ver, rawStack
			default:
				return strings.ToLower(stack), ver, rawStack
			}
		}
	}

	sc := s.Properties.SiteConfig
	switch {
	case sc.NodeVersion != "":
		return "nodejs", strings.TrimPrefix(sc.NodeVersion, "~"), "node " + sc.NodeVersion
	case sc.PythonVersion != "":
		return "python", sc.PythonVersion, "python " + sc.PythonVersion
	case sc.JavaVersion != "":
		return "java", sc.JavaVersion, "java " + sc.JavaVersion
	case sc.PHPVersion != "":
		return "php", sc.PHPVersion, "php " + sc.PHPVersion
	case sc.NetFrameworkVersion != "":
		return "dotnet", strings.TrimPrefix(sc.NetFrameworkVersion, "v"), "dotnet " + sc.NetFrameworkVersion
	default:
		return "serverless", "", s.Kind
	}
}

func shortSub(subID string) string {
	s := strings.ToLower(strings.TrimSpace(subID))
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func fetchAzureIMDSToken(ctx context.Context, httpClient *http.Client) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Metadata", "true")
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
