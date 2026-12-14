package server

import (
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/toni/karon/internal/model"
)

// Server wires HTTP routes to Store and CVEEnricher.
type Server struct {
	store    *Store
	enricher *CVEEnricher
	apiKey   string
	webDir   string
	mux      *http.ServeMux
}

func NewServer(store *Store, enricher *CVEEnricher, apiKey, webDir string) *Server {
	s := &Server{
		store:    store,
		enricher: enricher,
		apiKey:   apiKey,
		webDir:   webDir,
		mux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// CORS headers for local development
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Content-Encoding")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/snapshots", s.handleIngestSnapshot)
	s.mux.HandleFunc("GET /api/v1/overview", s.handleOverview)
	s.mux.HandleFunc("GET /api/v1/apps", s.handleListApps)
	s.mux.HandleFunc("GET /api/v1/apps/{id}", s.handleGetApp)
	s.mux.HandleFunc("GET /api/v1/apps/{id}/sbom", s.handleGetAppSBOM)
	s.mux.HandleFunc("GET /api/v1/runtimes", s.handleListRuntimes)
	s.mux.HandleFunc("GET /api/v1/legacy", s.handleListLegacyRadar)
	s.mux.HandleFunc("GET /api/v1/export/inventory.csv", s.handleExportInventoryCSV)
	s.mux.HandleFunc("GET /api/v1/hosts", s.handleListHosts)
	s.mux.HandleFunc("GET /api/v1/components", s.handleListComponents)
	s.mux.HandleFunc("GET /api/v1/vulnerabilities", s.handleListVulnerabilities)
	s.mux.HandleFunc("GET /api/v1/vulnerabilities/status", s.handleSyncStatus)
	s.mux.HandleFunc("POST /api/v1/vulnerabilities/sync", s.handleSyncVulnerabilities)

	// Static SPA web UI fallback
	s.mux.HandleFunc("/", s.handleSPA)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"time":   time.Now().UTC().Format(time.RFC3339),
		"cve":    s.enricher.Status(),
	})
}

func (s *Server) handleIngestSnapshot(w http.ResponseWriter, r *http.Request) {
	if s.apiKey != "" {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer "+s.apiKey {
			writeError(w, http.StatusUnauthorized, "invalid api key")
			return
		}
	}

	var reader io.Reader = io.LimitReader(r.Body, 32<<20) // 32MB cap
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		defer gz.Close()
		reader = gz
	}

	var snap model.Snapshot
	if err := json.NewDecoder(reader).Decode(&snap); err != nil {
		writeError(w, http.StatusBadRequest, "invalid snapshot JSON: "+err.Error())
		return
	}
	if snap.App.Name == "" {
		snap.App.Name = snap.Host.Hostname
	}
	if snap.App.Environment == "" {
		snap.App.Environment = "default"
	}

	appID, err := s.store.IngestSnapshot(r.Context(), &snap)
	if err != nil {
		log.Printf("[karon-server] ingest error: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to store snapshot")
		return
	}

	log.Printf("[karon-server] ingested snapshot agent=%s app=%s host=%s procs=%d components=%d",
		snap.AgentID, appID, snap.Host.Hostname, len(snap.Processes), len(snap.SBOM.Components))

	// Trigger background CVE enrichment (Grype if available + OSV.dev)
	go func(bom model.CycloneDXBOM) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if _, err := s.enricher.EnrichSBOMWithGrype(ctx, bom); err != nil {
			log.Printf("[karon-server] grype enrich note: %v", err)
		}
		if n, err := s.enricher.SyncAll(ctx); err != nil {
			log.Printf("[karon-server] osv sync error: %v", err)
		} else if n > 0 {
			log.Printf("[karon-server] osv enriched %d vulnerability links", n)
		}
	}(snap.SBOM)

	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":     "accepted",
		"app_id":     appID,
		"processes":  len(snap.Processes),
		"components": len(snap.SBOM.Components),
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ov, err := s.store.GetOverview(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleListApps(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	apps, err := s.store.ListApps(r.Context(), q.Get("env"), q.Get("team"), q.Get("q"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if apps == nil {
		apps = []AppSummary{}
	}
	writeJSON(w, http.StatusOK, apps)
}

func (s *Server) handleGetApp(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("id")
	appID, err := url.PathUnescape(rawID)
	if err != nil {
		appID = rawID
	}
	detail, err := s.store.GetAppDetail(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleGetAppSBOM(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("id")
	appID, err := url.PathUnescape(rawID)
	if err != nil {
		appID = rawID
	}
	bom, err := s.store.GetAppSBOM(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="sbom-`+strings.ReplaceAll(appID, "::", "-")+`.cdx.json"`)
	writeJSON(w, http.StatusOK, bom)
}

func (s *Server) handleListRuntimes(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ListRuntimeMatrix(r.Context(), r.URL.Query().Get("runtime"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []RuntimeMatrixRow{}
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleListLegacyRadar(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ListLegacyRadar(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []ProcessView{}
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleExportInventoryCSV(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="karon-inventory.csv"`)
	if err := s.store.ExportInventoryCSV(r.Context(), w); err != nil {
		log.Printf("[karon-server] csv export error: %v", err)
	}
}

func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.store.ListHosts(r.Context(), r.URL.Query().Get("platform"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if hosts == nil {
		hosts = []HostSummary{}
	}
	writeJSON(w, http.StatusOK, hosts)
}

func (s *Server) handleListComponents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	comps, err := s.store.ListComponents(r.Context(), q.Get("q"), q.Get("ecosystem"), q.Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if comps == nil {
		comps = []ComponentView{}
	}
	writeJSON(w, http.StatusOK, comps)
}

func (s *Server) handleListVulnerabilities(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	vulns, err := s.store.ListVulnerabilities(r.Context(), q.Get("severity"), q.Get("q"), q.Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if vulns == nil {
		vulns = []VulnerabilitySummary{}
	}
	writeJSON(w, http.StatusOK, vulns)
}

func (s *Server) handleSyncStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.enricher.Status())
}

func (s *Server) handleSyncVulnerabilities(w http.ResponseWriter, r *http.Request) {
	count, err := s.enricher.SyncAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "partial",
			"matched": count,
			"warning": err.Error(),
			"cve":     s.enricher.Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"matched": count,
		"cve":     s.enricher.Status(),
	})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if s.webDir == "" {
		writeJSON(w, http.StatusOK, map[string]string{
			"service": "karon-server",
			"message": "API is running. Start the web UI dev server or pass --web-dir=web/dist.",
		})
		return
	}
	cleaned := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
	target := filepath.Join(s.webDir, cleaned)
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		http.ServeFile(w, r, target)
		return
	}
	indexPath := filepath.Join(s.webDir, "index.html")
	if _, err := os.Stat(indexPath); err == nil {
		http.ServeFile(w, r, indexPath)
		return
	}
	http.NotFound(w, r)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
