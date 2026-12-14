package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/toni/karon/internal/agent"
	"github.com/toni/karon/internal/model"
)

const agentVersion = "0.2.0"

func main() {
	// Production safety: keep karon-agent single-core so it never contends with host workloads.
	runtime.GOMAXPROCS(1)

	var (
		configPath = flag.String("config", "", "Path to YAML agent configuration file")
		serverURL  = flag.String("server", "", "Override karon-server URL (e.g. http://localhost:8080)")
		appName    = flag.String("app", "", "Override application name")
		envName    = flag.String("env", "", "Override environment (prod, staging, dev)")
		teamName   = flag.String("team", "", "Override owning team")
		interval   = flag.Duration("interval", 0, "Override scan interval (e.g. 60s, 5m)")
		once       = flag.Bool("once", false, "Run a single discovery & submission cycle and exit")
		dryRun     = flag.Bool("dry-run", false, "Print discovered snapshot JSON to stdout instead of submitting")
	)
	flag.Parse()

	cfg, err := agent.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("karon-agent: %v", err)
	}
	if *serverURL != "" {
		cfg.ServerURL = *serverURL
	}
	if *appName != "" {
		cfg.App.Name = *appName
	}
	if *envName != "" {
		cfg.App.Environment = *envName
	}
	if *teamName != "" {
		cfg.App.Team = *teamName
	}
	if *interval > 0 {
		cfg.Interval = *interval
	}

	crawler := agent.NewProcessCrawler(cfg)
	sbomCollector := agent.NewSBOMCollector(cfg)
	client := agent.NewClient(cfg.ServerURL, cfg.APIKey)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	scanCount := 0
	runScan := func() {
		scanCount++
		if scanCount%20 == 0 {
			crawler.ResetCaches()
		}

		log.Printf("[karon-agent] scanning host=%s app=%s env=%s ...", cfg.AgentID, cfg.App.Name, cfg.App.Environment)

		hostInfo := agent.CollectHostInfo()
		procs, err := crawler.Crawl()
		if err != nil {
			log.Printf("[karon-agent] process crawl error: %v", err)
		}
		sbom, scannerInfo := sbomCollector.Collect(hostInfo, procs)

		snap := &model.Snapshot{
			SchemaVersion: "1.0",
			AgentID:       cfg.AgentID,
			AgentVersion:  agentVersion,
			CollectedAt:   time.Now().UTC(),
			App:           cfg.App,
			Host:          hostInfo,
			Processes:     procs,
			SBOM:          sbom,
			Scanner:       scannerInfo,
		}

		log.Printf("[karon-agent] discovered os=%s %s platform=%s processes=%d sbom_components=%d syft=%v (%dms)",
			hostInfo.OSName, hostInfo.OSVersion, hostInfo.Platform,
			len(procs), len(sbom.Components), scannerInfo.SyftAvailable, scannerInfo.DurationMS)

		if *dryRun {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(snap); err != nil {
				log.Printf("[karon-agent] encode error: %v", err)
			}
			return
		}

		if err := client.Submit(ctx, snap); err != nil {
			log.Printf("[karon-agent] submit failed: %v", err)
		} else {
			log.Printf("[karon-agent] submitted snapshot to %s successfully", cfg.ServerURL)
		}

		// Return transient scan buffers to the OS to keep idle RSS low
		debug.FreeOSMemory()
	}

	runScan()
	if *once || *dryRun {
		return
	}

	fmt.Fprintf(os.Stderr, "[karon-agent] daemon running; scanning every ~%s (±15%% jitter, GOMAXPROCS=1)\n", cfg.Interval)
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	timer := time.NewTimer(jitterDuration(cfg.Interval, rng))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("[karon-agent] shutting down cleanly")
			return
		case <-timer.C:
			runScan()
			timer.Reset(jitterDuration(cfg.Interval, rng))
		}
	}
}

func jitterDuration(base time.Duration, rng *rand.Rand) time.Duration {
	if base <= 0 {
		return 60 * time.Second
	}
	// ±15% jitter avoids fleet-wide thundering herds on karon-server
	spread := float64(base) * 0.15
	offset := (rng.Float64()*2 - 1) * spread
	d := time.Duration(float64(base) + offset)
	if d < time.Second {
		return time.Second
	}
	return d
}
