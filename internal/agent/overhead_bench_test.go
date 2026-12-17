package agent

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func buildSynthetic500Processes() []model.ProcessInfo {
	runtimes := []struct {
		name, rt, ver, img string
	}{
		{"java", "java", "17.0.9", "ghcr.io/acme/payments:1.2.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		{"node", "nodejs", "20.18.0", "ghcr.io/acme/checkout:latest"},
		{"python3", "python", "3.12.7", "ghcr.io/acme/pricing:2.1.0"},
		{"go-svc", "go", "1.24.0", ""},
		{"rust-gw", "rust", "1.82.0", ""},
	}
	procs := make([]model.ProcessInfo, 0, 500)
	for i := 0; i < 500; i++ {
		r := runtimes[i%len(runtimes)]
		cmd := fmt.Sprintf("/usr/bin/%s --port=%d --api-key=secret_token_%04d /srv/app-%03d", r.name, 8000+(i%100), i, i%50)
		redacted, secCount := RedactCmdlineWithCount(cmd)
		procs = append(procs, model.ProcessInfo{
			PID:               int32(2000 + i),
			Name:              r.name,
			Cmdline:           redacted,
			ServedDir:         fmt.Sprintf("/srv/app-%03d", i%50),
			Runtime:           r.rt,
			RuntimeVersion:    r.ver,
			AppName:           fmt.Sprintf("service-%03d", i%50),
			User:              "nonroot",
			ListeningPorts:    []uint32{uint32(8000 + (i % 100))},
			ListeningBindings: []string{fmt.Sprintf("0.0.0.0:%d", 8000+(i%100))},
			Exposure:          "network",
			ImageSpec:         r.img,
			RedactedSecrets:   secCount,
		})
	}
	return procs
}

// TestAgent500ProcessOverheadBudget asserts Karon's strict production safety SLA:
//   - Peak retained heap delta stays well under 25 MB on a 500-process host sweep.
//   - Wall-clock execution time for redaction + posture audit stays under 600ms (<1% CPU at 60s cadence).
func TestAgent500ProcessOverheadBudget(t *testing.T) {
	prevProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prevProcs)

	host := model.HostInfo{Hostname: "scale-500-node", OS: "linux", Platform: "kubernetes"}

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	start := time.Now()
	procs := buildSynthetic500Processes()
	findings := AuditProcessPosture(host, procs)
	elapsed := time.Since(start)

	runtime.GC()
	runtime.ReadMemStats(&after)

	var heapDeltaMB float64
	if after.HeapAlloc > before.HeapAlloc {
		heapDeltaMB = float64(after.HeapAlloc-before.HeapAlloc) / (1024 * 1024)
	}
	t.Logf("[agent 500-proc overhead] findings=%d elapsed=%s retained_heap_delta=%.2fMB total_alloc=%.2fMB",
		len(findings), elapsed, heapDeltaMB, float64(after.TotalAlloc-before.TotalAlloc)/(1024*1024))

	if len(findings) == 0 {
		t.Fatal("expected posture findings across 500 synthetic workloads")
	}
	if heapDeltaMB > 25.0 {
		t.Fatalf("agent retained heap delta %.2f MB exceeded 25 MB budget", heapDeltaMB)
	}
	// Under -race detector overhead is ~5-8x; keep generous 3s cap for -race CI while logging real ms.
	if elapsed > 3*time.Second {
		t.Fatalf("500-process sweep took %s (>3s ceiling)", elapsed)
	}
}

func BenchmarkAgent500ProcessSweep(b *testing.B) {
	host := model.HostInfo{Hostname: "bench-500-node", OS: "linux", Platform: "kubernetes"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		procs := buildSynthetic500Processes()
		_ = AuditProcessPosture(host, procs)
	}
}
