package server

import (
	"context"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aterreno/karon/internal/model"
)

func buildBenchmarkSnapshot(hostIdx int, compCount int) *model.Snapshot {
	comps := make([]model.CycloneDXComponent, 0, compCount)
	for i := 0; i < compCount; i++ {
		comps = append(comps, model.CycloneDXComponent{
			Type:    "library",
			Name:    fmt.Sprintf("pkg-lib-%d", i),
			Version: fmt.Sprintf("1.%d.0", i%20),
			PURL:    fmt.Sprintf("pkg:npm/pkg-lib-%d@1.%d.0", i, i%20),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: "npm"},
				{Name: "karon:source_dir", Value: "/srv/app"},
			},
		})
	}
	return &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       fmt.Sprintf("bench-agent-%03d", hostIdx),
		AgentVersion:  "0.9.0",
		CollectedAt:   time.Now().UTC(),
		App: model.AppMeta{
			Name:        fmt.Sprintf("service-%03d", hostIdx%25),
			Environment: "prod",
			Team:        fmt.Sprintf("team-%02d", hostIdx%5),
			Criticality: "tier-1",
		},
		Host: model.HostInfo{
			Hostname:      fmt.Sprintf("prod-node-%03d", hostIdx),
			OSName:        "Ubuntu",
			OSDistro:      "ubuntu",
			OSVersion:     "24.04",
			Arch:          "amd64",
			Platform:      "kubernetes",
			KernelVersion: "6.8.0",
		},
		Processes: []model.ProcessInfo{
			{
				PID:            1001,
				Name:           "node",
				Runtime:        "node",
				RuntimeVersion: "20.18.0",
				ServedDir:      "/srv/app",
				ListeningPorts: []uint32{8080},
				Exposure:       "cluster",
			},
			{
				PID:            1002,
				Name:           "java",
				Runtime:        "java",
				RuntimeVersion: "21.0.4",
				ServedDir:      "/opt/svc",
				ListeningPorts: []uint32{8443},
				Exposure:       "public",
			},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Components:  comps,
		},
	}
}

// BenchmarkSnapshotIngestSQLite measures steady-state multi-host snapshot ingestion throughput
// (including SHA-256 SBOM deduplication and throttled daily metrics rollups).
func BenchmarkSnapshotIngestSQLite(b *testing.B) {
	store, err := OpenStore(filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	// Pre-build 50 realistic host snapshots (30 components each = 1,500 fleet components)
	snaps := make([]*model.Snapshot, 50)
	for i := range snaps {
		snaps[i] = buildBenchmarkSnapshot(i, 30)
	}

	b.ResetTimer()
	var counter atomic.Int64
	b.RunParallel(func(pb *testing.PB) {
		ctx := context.Background()
		for pb.Next() {
			n := int(counter.Add(1))
			if _, err := store.IngestSnapshot(ctx, snaps[n%len(snaps)]); err != nil {
				b.Fatalf("IngestSnapshot: %v", err)
			}
		}
	})
}

// BenchmarkFleetOverview100Hosts measures dashboard overview query latency across a 100-host fleet
// (200 live runtimes, 3,000 SBOM components).
func BenchmarkFleetOverview100Hosts(b *testing.B) {
	store, err := OpenStore(filepath.Join(b.TempDir(), "fleet100.db"))
	if err != nil {
		b.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	for i := 0; i < 100; i++ {
		if _, err := store.IngestSnapshot(ctx, buildBenchmarkSnapshot(i, 30)); err != nil {
			b.Fatalf("seed host %d: %v", i, err)
		}
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := store.GetOverview(ctx); err != nil {
			b.Fatalf("GetOverview: %v", err)
		}
	}
}

// BenchmarkOrgRenovatePreset measures org-wide Mend Renovate preset generation latency.
func BenchmarkOrgRenovatePreset(b *testing.B) {
	store, err := OpenStore(filepath.Join(b.TempDir(), "preset.db"))
	if err != nil {
		b.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	if err := SeedDemoData(ctx, store); err != nil {
		b.Fatalf("SeedDemoData: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := store.GenerateOrgRenovatePreset(ctx, "", nil); err != nil {
			b.Fatalf("GenerateOrgRenovatePreset: %v", err)
		}
	}
}
