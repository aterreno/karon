package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

// ScanContainerImage scans a container image reference (e.g. "ghcr.io/org/app:v1.2" or local "dir:./app")
// using Anchore Syft when installed (or native served-dir scanning for local directories), producing
// a standard Karon Snapshot suitable for Pre-Deploy CI Policy Gate evaluation.
func ScanContainerImage(ctx context.Context, imageRef string, cfg *Config, agentVersion string) (*model.Snapshot, error) {
	ref := strings.TrimSpace(imageRef)
	if ref == "" {
		return nil, fmt.Errorf("image reference is required")
	}
	start := time.Now()

	appMeta := cfg.App
	hostName, _ := os.Hostname()
	if appMeta.Name == "" || appMeta.Name == "unknown" || (hostName != "" && appMeta.Name == hostName) {
		appMeta.Name = deriveAppNameFromImage(ref)
	}
	if appMeta.Environment == "" {
		appMeta.Environment = "prod"
	}

	bom := model.CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: model.CycloneDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools:     []model.CycloneDXTool{{Vendor: "Karon", Name: "karon-agent-ci-gate", Version: agentVersion}},
		},
		Components: []model.CycloneDXComponent{},
	}
	scanner := model.ScannerInfo{ScannedPaths: []string{ref}}

	// Local directory mode ("dir:/path" or existing filesystem dir) works offline without Syft or Docker.
	// Disable ScanOSPackages so CI runner host packages NEVER bleed into the candidate image SBOM!
	localDir := strings.TrimPrefix(ref, "dir:")
	if st, err := os.Stat(localDir); err == nil && st.IsDir() {
		scanCfg := *cfg
		scanCfg.Scan.ScanOSPackages = false
		collector := NewSBOMCollector(&scanCfg)
		proc := model.ProcessInfo{
			PID:       1,
			Name:      appMeta.Name,
			ServedDir: localDir,
			Cwd:       localDir,
			ImageRef:  ref,
		}
		bom, scanner = collector.Collect(model.HostInfo{OS: "linux", Platform: "container-image"}, []model.ProcessInfo{proc})
	} else {
		syftBin := strings.TrimSpace(cfg.Scan.SyftPath)
		if syftBin == "" {
			syftBin = "syft"
		}
		syftPath, err := exec.LookPath(syftBin)
		if err != nil {
			return nil, fmt.Errorf("syft binary required to scan remote container image %q (install syft or pass a local dir:path)", ref)
		}
		scanCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(scanCtx, syftPath, ref, "-o", "cyclonedx-json", "--quiet")
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("syft scan %q failed: %w", ref, err)
		}
		var syftDoc struct {
			Components []model.CycloneDXComponent `json:"components"`
		}
		if err := json.Unmarshal(out, &syftDoc); err != nil {
			return nil, fmt.Errorf("parse syft cyclonedx JSON: %w", err)
		}
		scanner.SyftAvailable = true
		for _, c := range syftDoc.Components {
			if c.Name == "" {
				continue
			}
			eco := ecosystemFromPURL(c.PURL)
			c.Properties = append(c.Properties,
				model.CycloneDXProperty{Name: "karon:ecosystem", Value: eco},
				model.CycloneDXProperty{Name: "karon:source_dir", Value: ref},
				model.CycloneDXProperty{Name: "karon:scanner", Value: "syft-image"},
			)
			bom.Components = append(bom.Components, c)
		}
	}

	scanner.DurationMS = time.Since(start).Milliseconds()
	snap := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "karon-ci-gate",
		AgentVersion:  agentVersion,
		CollectedAt:   time.Now().UTC(),
		App:           appMeta,
		Host: model.HostInfo{
			Hostname:  appMeta.Name + "-candidate",
			MachineID: "ci-image-" + appMeta.Name,
			OS:        "linux",
			OSName:    "Container Image",
			OSVersion: ref,
			Platform:  "container-image",
		},
		Processes: []model.ProcessInfo{
			{
				PID:       1,
				Name:      appMeta.Name,
				Runtime:   inferRuntimeFromBOM(bom.Components),
				ServedDir: ref,
				ImageRef:  ref,
				GitRepo:   SanitizeRepoURL(os.Getenv("GITHUB_REPOSITORY_URL")),
				GitCommit: strings.TrimSpace(os.Getenv("GITHUB_SHA")),
			},
		},
		SBOM:    bom,
		Scanner: scanner,
	}
	return snap, nil
}

func deriveAppNameFromImage(ref string) string {
	clean := strings.TrimPrefix(ref, "dir:")
	clean = strings.Split(clean, "@")[0]
	clean = strings.Split(clean, ":")[0]
	parts := strings.Split(strings.Trim(clean, "/"), "/")
	if len(parts) > 0 && parts[len(parts)-1] != "" {
		return parts[len(parts)-1]
	}
	return "candidate-image"
}

func inferRuntimeFromBOM(comps []model.CycloneDXComponent) string {
	for _, c := range comps {
		p := strings.ToLower(c.PURL)
		switch {
		case strings.HasPrefix(p, "pkg:npm/"):
			return "nodejs"
		case strings.HasPrefix(p, "pkg:maven/"):
			return "java"
		case strings.HasPrefix(p, "pkg:pypi/"):
			return "python"
		case strings.HasPrefix(p, "pkg:golang/"):
			return "go"
		case strings.HasPrefix(p, "pkg:cargo/"):
			return "rust"
		case strings.HasPrefix(p, "pkg:nuget/"):
			return "dotnet"
		}
	}
	return "container"
}
