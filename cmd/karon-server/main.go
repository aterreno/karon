package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/toni/karon/internal/server"
	"github.com/toni/karon/internal/version"
)

func main() {
	defaultAddr := ":8080"
	if p := os.Getenv("PORT"); p != "" {
		defaultAddr = ":" + p
	}
	defaultDB := "karon.db"
	if v := os.Getenv("KARON_DB"); v != "" {
		defaultDB = v
	}
	defaultSeed := os.Getenv("KARON_SEED_DEMO") == "true" || os.Getenv("KARON_SEED_DEMO") == "1"
	defaultGrype := true
	if v := os.Getenv("KARON_ENABLE_GRYPE"); v == "false" || v == "0" {
		defaultGrype = false
	}

	var (
		showVersion     = flag.Bool("version", false, "Print karon-server version and exit")
		addr            = flag.String("addr", defaultAddr, "HTTP listen address (defaults to :$PORT or :8080)")
		dbPath          = flag.String("db", defaultDB, "Path to SQLite database file")
		apiKey          = flag.String("api-key", os.Getenv("KARON_API_KEY"), "Optional Bearer token required for agent ingestion")
		webDir          = flag.String("web-dir", "", "Path to built frontend directory (e.g. web/dist)")
		seedDemo        = flag.Bool("seed-demo", defaultSeed, "Seed sample multi-platform enterprise landscape if DB is empty")
		enableGrype     = flag.Bool("enable-grype", defaultGrype, "Enable Anchore Grype CVE matching when grype binary is installed")
		cveSyncInterval = flag.Duration("cve-sync-interval", 6*time.Hour, "Periodic OSV.dev/Grype CVE refresh interval (0 to disable)")
	)
	flag.Parse()
	if *showVersion {
		fmt.Printf("karon-server v%s\n", version.Normalized())
		return
	}

	store, err := server.OpenStore(*dbPath)
	if err != nil {
		log.Fatalf("karon-server: %v", err)
	}
	defer store.Close()

	if *seedDemo {
		ov, err := store.GetOverview(context.Background())
		if err == nil && ov.TotalApps == 0 {
			log.Printf("[karon-server] database is empty; seeding demo enterprise landscape...")
			if err := server.SeedDemoData(context.Background(), store); err != nil {
				log.Printf("[karon-server] demo seed error: %v", err)
			}
		}
	}

	enricher := server.NewCVEEnricher(store)
	enricher.SetGrypeEnabled(*enableGrype)
	srv := server.NewServer(store, enricher, *apiKey, *webDir)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Warm up Anchore Grype vulnerability DB asynchronously on startup (if installed & enabled)
	enricher.WarmupGrypeDB(ctx)

	// Background periodic CVE sync
	if *cveSyncInterval > 0 {
		go func() {
			ticker := time.NewTicker(*cveSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					syncCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
					n, err := enricher.SyncAll(syncCtx)
					cancel()
					if err != nil {
						log.Printf("[karon-server] periodic CVE sync warning: %v", err)
					} else {
						log.Printf("[karon-server] periodic CVE sync complete: %d vuln links", n)
					}
				}
			}
		}()
	}

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	displayURL := "http://" + *addr
	if len(*addr) > 0 && (*addr)[0] == ':' {
		displayURL = "http://localhost" + *addr
	}
	go func() {
		log.Printf("[karon-server] v%s listening on %s (db=%s, web=%q, grype=%v)",
			version.Normalized(), displayURL, *dbPath, *webDir, enricher.Status().GrypeAvailable)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("karon-server: listen error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("[karon-server] shutting down...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutCtx)
}
