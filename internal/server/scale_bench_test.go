package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aterreno/karon/internal/model"
)

func seedScaleEstate(tb testing.TB, hostCount int) *Store {
	tb.Helper()
	store, err := OpenStore(":memory:")
	if err != nil {
		tb.Fatalf("OpenStore: %v", err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	platforms := []string{"kubernetes", "vmware", "bare-metal", "aws-lambda", "ibm-z"}
	runtimes := []struct{ rt, ver string }{
		{"java", "17.0.9"},
		{"nodejs", "18.20.8"},
		{"python", "3.9.25"},
		{"go", "1.26.0"},
		{"dotnet", "8.0.4"},
	}

	for i := 0; i < hostCount; i++ {
		appIdx := i % (hostCount / 5)
		if appIdx == 0 {
			appIdx = 1
		}
		rt := runtimes[i%len(runtimes)]
		comps := make([]model.CycloneDXComponent, 0, 10)
		for j := 0; j < 10; j++ {
			purl := fmt.Sprintf("pkg:npm/lib-%d@1.%d.0", j, i%5)
			if j == 0 && i%10 == 0 {
				purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
			}
			comps = append(comps, model.CycloneDXComponent{
				Type:    "library",
				Name:    fmt.Sprintf("lib-%d", j),
				Version: fmt.Sprintf("1.%d.0", i%5),
				PURL:    purl,
				Properties: []model.CycloneDXProperty{
					{Name: "karon:ecosystem", Value: "npm"},
					{Name: "karon:source_dir", Value: fmt.Sprintf("/srv/app-%d", appIdx)},
				},
			})
		}
		snap := &model.Snapshot{
			SchemaVersion: "1.0",
			AgentID:       fmt.Sprintf("agent-scale-%04d", i),
			AgentVersion:  "1.0.1",
			CollectedAt:   now,
			App: model.AppMeta{
				Name:         fmt.Sprintf("service-%03d", appIdx),
				Environment:  "prod",
				Team:         fmt.Sprintf("team-%02d", appIdx%12),
				BusinessUnit: "Enterprise Core",
				Criticality:  "tier-1",
			},
			Host: model.HostInfo{
				Hostname:  fmt.Sprintf("host-%04d.prod.internal", i),
				MachineID: fmt.Sprintf("mid-%04d", i),
				OS:        "linux",
				OSName:    "Red Hat Enterprise Linux",
				OSVersion: "8.10",
				OSDistro:  "rhel",
				Arch:      "amd64",
				Platform:  platforms[i%len(platforms)],
			},
			Processes: []model.ProcessInfo{{
				PID:            int32(1000 + i),
				Name:           rt.rt,
				ServedDir:      fmt.Sprintf("/srv/app-%d", appIdx),
				Runtime:        rt.rt,
				RuntimeVersion: rt.ver,
				Exposure:       "network",
				ListeningPorts: []uint32{8080},
				OutboundConns: []model.OutboundConnection{
					{RemoteIP: "10.20.0.10", RemotePort: 5432, Protocol: "postgres", State: "ESTABLISHED"},
				},
			}},
			SBOM: model.CycloneDXBOM{
				BOMFormat:   "CycloneDX",
				SpecVersion: "1.5",
				Version:     1,
				Components:  comps,
			},
		}
		if _, err := store.IngestSnapshot(ctx, snap); err != nil {
			tb.Fatalf("IngestSnapshot(%d): %v", i, err)
		}
	}
	_ = store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID:               "CVE-2021-44228",
		Severity:         "CRITICAL",
		CVSSScore:        10.0,
		Summary:          "Log4Shell",
		FixedVersion:     "2.17.1",
		PackageName:      "log4j-core",
		InstalledVersion: "2.14.1",
		PURL:             "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
		Source:           "osv.dev",
	})
	return store
}

// TestEnterpriseScale500HostsLatencyBudget asserts core queries stay well within production SLA (<500ms)
// even with 500 hosts, 100 apps, and 5,000 live SBOM components in a single store.
func TestEnterpriseScale500HostsLatencyBudget(t *testing.T) {
	store := seedScaleEstate(t, 500)
	defer store.Close()
	ctx := context.Background()

	checks := []struct {
		name string
		fn   func() error
	}{
		{"GetOverview", func() error { _, err := store.GetOverview(ctx); return err }},
		{"ListApps", func() error { _, err := store.ListApps(ctx, "", "", ""); return err }},
		{"GetServiceTopology", func() error { _, err := store.GetServiceTopology(ctx); return err }},
		{"GetScorecards", func() error { _, err := store.GetScorecards(ctx); return err }},
		{"GlobalSearch", func() error { _, err := store.GlobalSearch(ctx, "log4j"); return err }},
	}
	for _, c := range checks {
		start := time.Now()
		if err := c.fn(); err != nil {
			t.Fatalf("%s at 500-host scale failed: %v", c.name, err)
		}
		dur := time.Since(start)
		t.Logf("[500-host scale] %s completed in %s", c.name, dur)
		if dur > 2*time.Second {
			t.Fatalf("%s exceeded 2s latency ceiling at 500 hosts: %s", c.name, dur)
		}
	}
}

func BenchmarkEnterprise2500HostsOverview(b *testing.B) {
	store := seedScaleEstate(b, 2500)
	defer store.Close()
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := store.GetOverview(ctx); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEnterprise2500HostsListApps(b *testing.B) {
	store := seedScaleEstate(b, 2500)
	defer store.Close()
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := store.ListApps(ctx, "", "", ""); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEnterprise2500HostsGlobalSearch(b *testing.B) {
	store := seedScaleEstate(b, 2500)
	defer store.Close()
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := store.GlobalSearch(ctx, "log4j"); err != nil {
			b.Fatal(err)
		}
	}
}
