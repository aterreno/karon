package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestInMemoryLoadedReachabilityPersistenceAndRBAC(t *testing.T) {
	ctx := context.Background()
	st, err := OpenStore(filepath.Join(t.TempDir(), "v220.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer st.Close()

	purlLoaded := "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
	purlDiskOnly := "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"

	// Team A app has log4j-core confirmed loaded in memory
	_, err = st.IngestSnapshot(ctx, &model.Snapshot{
		AgentID:     "agent-pay",
		CollectedAt: time.Now().UTC(),
		App:         model.AppMeta{Name: "payments-api", Environment: "prod", Team: "payments"},
		Host:        model.HostInfo{Hostname: "pay-01", MachineID: "m-pay-01", OS: "linux", Platform: "vm"},
		Processes:   []model.ProcessInfo{{PID: 101, Name: "java", AppName: "payments-api", Runtime: "java", RuntimeVersion: "17.0.10", Exposure: "internet", ListeningPorts: []uint32{8443}}},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.5",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", PURL: purlLoaded,
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "maven"},
						{Name: "karon:app", Value: "payments-api"},
						{Name: "karon:loaded_in_memory", Value: "true"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest payments: %v", err)
	}

	// Team B app has same library on disk ONLY (not confirmed loaded in memory)
	_, err = st.IngestSnapshot(ctx, &model.Snapshot{
		AgentID:     "agent-batch",
		CollectedAt: time.Now().UTC(),
		App:         model.AppMeta{Name: "batch-worker", Environment: "prod", Team: "analytics"},
		Host:        model.HostInfo{Hostname: "batch-01", MachineID: "m-batch-01", OS: "linux", Platform: "vm"},
		Processes:   []model.ProcessInfo{{PID: 202, Name: "java", AppName: "batch-worker", Runtime: "java", RuntimeVersion: "17.0.10", Exposure: "loopback"}},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.5",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", PURL: purlDiskOnly,
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "maven"},
						{Name: "karon:app", Value: "batch-worker"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest batch: %v", err)
	}

	// Attach Log4Shell CVE
	if err := st.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID:               "CVE-2021-44228",
		Severity:         "CRITICAL",
		CVSSScore:        10.0,
		Summary:          "Log4Shell RCE",
		IsKEV:            true,
		PURL:             purlLoaded,
		Ecosystem:        "maven",
		PackageName:      "log4j-core",
		InstalledVersion: "2.14.1",
		FixedVersion:     "2.17.1",
	}); err != nil {
		t.Fatalf("UpsertVulnerability: %v", err)
	}

	// Verify ListComponents reflects loaded_in_memory accurately per app
	comps, err := st.ListComponents(ctx, "log4j-core", "", "")
	if err != nil || len(comps) != 2 {
		t.Fatalf("ListComponents = %d, err=%v", len(comps), err)
	}
	loadedByApp := map[string]bool{}
	for _, c := range comps {
		loadedByApp[c.AppName] = c.LoadedInMemory
	}
	if !loadedByApp["payments-api"] || loadedByApp["batch-worker"] {
		t.Fatalf("unexpected LoadedInMemory map: %+v", loadedByApp)
	}

	// Verify ListVulnerabilities + LOADED filter
	vulns, err := st.ListVulnerabilities(ctx, "", "", "")
	if err != nil || len(vulns) != 1 {
		t.Fatalf("ListVulnerabilities = %d, err=%v", len(vulns), err)
	}
	if !vulns[0].ConfirmedLoaded {
		t.Fatalf("expected ConfirmedLoaded=true on org-wide CVE")
	}
	loadedOnly, err := st.ListVulnerabilities(ctx, "LOADED", "", "")
	if err != nil || len(loadedOnly) != 1 || len(loadedOnly[0].BlastRadius) != 1 || loadedOnly[0].BlastRadius[0].AppName != "payments-api" {
		t.Fatalf("expected LOADED filter to return only payments-api target, got %+v", loadedOnly)
	}

	// Verify RBAC scoping does NOT leak ConfirmedLoaded from payments team to analytics team!
	analyticsAcc := AccessContext{Role: "developer", AllowedTeams: []string{"analytics"}}
	analyticsVulns := FilterVulnerabilitiesForAccess(vulns, analyticsAcc)
	if len(analyticsVulns) != 1 {
		t.Fatalf("expected 1 vuln for analytics team")
	}
	if analyticsVulns[0].ConfirmedLoaded {
		t.Fatalf("expected ConfirmedLoaded=false for analytics team (disk-only component), leaked from payments team!")
	}
}
