package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/karon-sh/karon/internal/server"
	"github.com/karon-sh/karon/internal/version"
)

func envDuration(key string, fallback time.Duration) time.Duration {
	if raw := os.Getenv(key); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil {
			return d
		}
	}
	return fallback
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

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

	defaultPodTTL := 2 * time.Hour
	defaultHostTTL := 72 * time.Hour
	if defaultSeed {
		// Keep demo seeded hosts alive indefinitely unless explicitly overridden
		defaultPodTTL = 0
		defaultHostTTL = 0
	}

	var (
		showVersion       = flag.Bool("version", false, "Print karon-server version and exit")
		addr              = flag.String("addr", defaultAddr, "HTTP listen address (defaults to :$PORT or :8080)")
		dbPath            = flag.String("db", defaultDB, "SQLite file path or PostgreSQL DSN (postgres://user:pass@host:5432/karon)")
		apiKey            = flag.String("api-key", os.Getenv("KARON_API_KEY"), "Optional Bearer token required for agent ingestion")
		readAPIKey        = flag.String("read-api-key", os.Getenv("KARON_READ_API_KEY"), "Optional Bearer token required for read APIs, /metrics, and manual CVE sync")
		corsOrigin        = flag.String("cors-origin", os.Getenv("KARON_CORS_ORIGIN"), "Optional Access-Control-Allow-Origin value (empty disables cross-origin CORS)")
		webhookURL        = flag.String("webhook-url", os.Getenv("KARON_WEBHOOK_URL"), "Optional Slack/Teams/JSON webhook URL for new CRITICAL & CISA KEV alerts")
		policyFile        = flag.String("policy-file", os.Getenv("KARON_POLICY_FILE"), "Optional YAML file defining custom runtime governance policy rules")
		rbacFile          = flag.String("rbac-file", os.Getenv("KARON_RBAC_FILE"), "Optional YAML file mapping Google SSO users/domains to RBAC roles & teams")
		auditLog          = flag.String("audit-log", os.Getenv("KARON_AUDIT_LOG"), "Optional path for append-only SHA-256 hash-chained JSONL SIEM audit log")
		tlsCert           = flag.String("tls-cert", os.Getenv("KARON_TLS_CERT"), "Optional server TLS certificate PEM path (enables HTTPS)")
		tlsKey            = flag.String("tls-key", os.Getenv("KARON_TLS_KEY"), "Optional server TLS private key PEM path (enables HTTPS)")
		tlsClientCA       = flag.String("tls-client-ca", os.Getenv("KARON_TLS_CLIENT_CA"), "Optional CA certificate PEM path to verify agent mTLS client certificates")
		mtlsRequireAgent  = flag.Bool("mtls-require-agent", os.Getenv("KARON_MTLS_REQUIRE_AGENT") == "true" || os.Getenv("KARON_MTLS_REQUIRE_AGENT") == "1", "Require a valid mTLS client certificate on agent ingest & CI gate endpoints")
		mcpStdio          = flag.Bool("mcp-stdio", false, "Run read-only Model Context Protocol (MCP) JSON-RPC server over stdin/stdout and exit")
		backupPath        = flag.String("backup", "", "Write a consistent SQLite hot backup (VACUUM INTO) to this path and exit")
		oidcIssuer        = flag.String("oidc-issuer", os.Getenv("KARON_OIDC_ISSUER"), "Optional OIDC Discovery issuer URL (Google, Microsoft Entra ID, Okta, Keycloak)")
		oidcProvider      = flag.String("oidc-provider", os.Getenv("KARON_OIDC_PROVIDER"), "Optional OIDC provider label override (google, entra, okta, oidc)")
		oidcClientID      = flag.String("oidc-client-id", firstEnv("KARON_OIDC_CLIENT_ID", "KARON_GOOGLE_CLIENT_ID"), "Optional OIDC client ID")
		oidcClientSecret  = flag.String("oidc-client-secret", firstEnv("KARON_OIDC_CLIENT_SECRET", "KARON_GOOGLE_CLIENT_SECRET"), "Optional OIDC client secret")
		oidcRedirectURL   = flag.String("oidc-redirect-url", firstEnv("KARON_OIDC_REDIRECT_URL", "KARON_GOOGLE_REDIRECT_URL"), "Optional OIDC callback redirect URL")
		oidcAllowedDom    = flag.String("oidc-allowed-domains", firstEnv("KARON_OIDC_ALLOWED_DOMAINS", "KARON_GOOGLE_ALLOWED_DOMAINS"), "Optional comma-separated allowed OIDC email domains")
		otlpEndpoint      = flag.String("otlp-endpoint", os.Getenv("KARON_OTLP_ENDPOINT"), "Optional OpenTelemetry OTLP/HTTP endpoint (e.g. http://otel-collector:4318/v1/metrics)")
		otlpHeaders       = flag.String("otlp-headers", os.Getenv("KARON_OTLP_HEADERS"), "Optional comma-separated OTLP HTTP headers (e.g. Authorization=Bearer xxx)")
		otlpInterval      = flag.Duration("otlp-interval", envDuration("KARON_OTLP_INTERVAL", 60*time.Second), "OpenTelemetry OTLP metrics export interval")
		digestInterval    = flag.Duration("digest-interval", envDuration("KARON_DIGEST_INTERVAL", 0), "Optional scheduled Slack executive digest interval (e.g. 168h for weekly; 0 disabled)")
		dxSyncInterval    = flag.Duration("dx-sync-interval", envDuration("KARON_DX_SYNC_INTERVAL", 0), "Optional scheduled GetDX catalog sync interval with HA advisory lock (e.g. 1h; 0 disabled)")
		snowSyncInterval  = flag.Duration("servicenow-sync-interval", envDuration("KARON_SERVICENOW_SYNC_INTERVAL", 0), "Optional scheduled ServiceNow CMDB/Incident sync interval with HA advisory lock (e.g. 1h; 0 disabled)")
		alertCooldown     = flag.Duration("alert-cooldown", envDuration("KARON_ALERT_COOLDOWN", 6*time.Hour), "Per-finding deduplication cooldown for real-time KEV, shadow drift, TLS & mTLS webhook alerts")
		enrollCACert      = flag.String("enroll-ca-cert", os.Getenv("KARON_ENROLL_CA_CERT"), "Optional CA cert PEM path for 1-click agent enrollment & automated mTLS cert rotation (auto-generated if missing)")
		enrollCAKey       = flag.String("enroll-ca-key", os.Getenv("KARON_ENROLL_CA_KEY"), "Optional CA private key PEM path for 1-click agent enrollment & automated mTLS cert rotation")
		scimToken         = flag.String("scim-token", os.Getenv("KARON_SCIM_TOKEN"), "Optional Bearer token enabling SCIM 2.0 /scim/v2/Users & /Groups dynamic RBAC sync")
		hubURL            = flag.String("hub-url", os.Getenv("KARON_HUB_URL"), "Optional central Karon hub URL for multi-enclave spoke relay delta rollups")
		hubEnclaveID      = flag.String("hub-enclave-id", os.Getenv("KARON_HUB_ENCLAVE_ID"), "Unique enclave identifier when relaying signed rollups to a central hub")
		hubRegion         = flag.String("hub-region", os.Getenv("KARON_HUB_REGION"), "Optional enclave region/zone label (e.g. pci-cde-eu, mainframe-dmz)")
		hubAPIKey         = flag.String("hub-api-key", os.Getenv("KARON_HUB_API_KEY"), "Optional Bearer API key when shipping rollups to central hub")
		hubSigningSecret  = flag.String("hub-signing-secret", os.Getenv("KARON_HUB_SIGNING_SECRET"), "HMAC-SHA256 shared secret signing/verifying multi-enclave federation rollups")
		hubSyncInterval   = flag.Duration("hub-sync-interval", envDuration("KARON_HUB_SYNC_INTERVAL", 5*time.Minute), "Spoke-to-hub signed delta rollup interval when --hub-url is set")
		enablePostgresRLS = flag.Bool("enable-postgres-rls", os.Getenv("KARON_ENABLE_POSTGRES_RLS") == "true" || os.Getenv("KARON_ENABLE_POSTGRES_RLS") == "1", "Enable PostgreSQL Row-Level Security (RLS) tenant_id isolation policies on startup")
		webDir            = flag.String("web-dir", "", "Path to built frontend directory (e.g. web/dist)")
		seedDemo          = flag.Bool("seed-demo", defaultSeed, "Seed sample multi-platform enterprise landscape if DB is empty")
		enableGrype       = flag.Bool("enable-grype", defaultGrype, "Enable Anchore Grype CVE matching when grype binary is installed")
		cveSyncInterval   = flag.Duration("cve-sync-interval", envDuration("KARON_CVE_SYNC_INTERVAL", 6*time.Hour), "Periodic OSV.dev/Grype/CISA KEV refresh interval (0 to disable)")
		eolSyncInterval   = flag.Duration("eol-sync-interval", envDuration("KARON_EOL_SYNC_INTERVAL", 0), "Optional periodic endoflife.date EOL catalog refresh interval (e.g. 24h; 0 uses embedded offline catalog)")
		podTTL            = flag.Duration("pod-ttl", envDuration("KARON_POD_TTL", defaultPodTTL), "TTL before stale ephemeral kubernetes/docker pods are pruned (0 to disable)")
		hostTTL           = flag.Duration("host-ttl", envDuration("KARON_HOST_TTL", defaultHostTTL), "TTL before stale VMs/bare-metal hosts are pruned (0 to disable)")
		snapshotRetention = flag.Duration("snapshot-retention", envDuration("KARON_SNAPSHOT_RETENTION", 168*time.Hour), "Retention duration for historical snapshots (always keeps latest per app/host)")
	)
	flag.Parse()
	if *showVersion {
		fmt.Printf("karon-server v%s\n", version.Normalized())
		return
	}

	// If --seed-demo was passed on CLI (not env), disable automatic host/pod pruning unless explicitly overridden
	if *seedDemo && !defaultSeed {
		explicitPodTTL, explicitHostTTL := false, false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "pod-ttl" {
				explicitPodTTL = true
			}
			if f.Name == "host-ttl" {
				explicitHostTTL = true
			}
		})
		if !explicitPodTTL && os.Getenv("KARON_POD_TTL") == "" {
			*podTTL = 0
		}
		if !explicitHostTTL && os.Getenv("KARON_HOST_TTL") == "" {
			*hostTTL = 0
		}
	}

	store, err := server.OpenStore(*dbPath)
	if err != nil {
		log.Fatalf("karon-server: %v", err)
	}
	defer store.Close()

	if *backupPath != "" {
		bCtx, bCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer bCancel()
		if err := store.BackupSQLite(bCtx, *backupPath); err != nil {
			log.Fatalf("karon-server --backup: %v", err)
		}
		log.Printf("[karon-server] consistent SQLite backup written to %s", *backupPath)
		return
	}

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
	var notifier *server.AlertNotifier
	if *webhookURL != "" {
		notifier = server.NewAlertNotifier(*webhookURL)
		notifier.SetCooldown(*alertCooldown)
		enricher.SetNotifier(notifier)
		log.Printf("[karon-server] real-time KEV, shadow drift, TLS & mTLS webhook alerting enabled (cooldown=%s)", alertCooldown.String())
	}

	llmAPIKey := os.Getenv("KARON_LLM_API_KEY")
	llmProvider := os.Getenv("KARON_LLM_PROVIDER")
	if llmAPIKey == "" {
		if k := os.Getenv("GEMINI_API_KEY"); k != "" {
			llmAPIKey = k
			if llmProvider == "" {
				llmProvider = "gemini"
			}
		} else if k := os.Getenv("OPENAI_API_KEY"); k != "" {
			llmAPIKey = k
			if llmProvider == "" {
				llmProvider = "openai"
			}
		}
	}
	advisor := server.NewRemediationAdvisor(server.LLMConfig{
		Provider: llmProvider,
		APIKey:   llmAPIKey,
		Endpoint: os.Getenv("KARON_LLM_ENDPOINT"),
		Model:    os.Getenv("KARON_LLM_MODEL"),
	})

	var allowedDomains []string
	if rawDom := *oidcAllowedDom; rawDom != "" {
		for _, d := range strings.Split(rawDom, ",") {
			if clean := strings.TrimSpace(d); clean != "" {
				allowedDomains = append(allowedDomains, clean)
			}
		}
	}
	// Fail-fast security configuration validation (never silently downgrade to open admin or plaintext HTTP)
	if (*oidcClientID != "" || *oidcClientSecret != "" || *oidcIssuer != "") && (*oidcClientID == "" || *oidcClientSecret == "") {
		log.Fatalf("karon-server: partial OIDC/Google SSO config detected — both --oidc-client-id and --oidc-client-secret are required")
	}
	if *rbacFile != "" {
		if _, err := server.LoadRBACStrict(*rbacFile); err != nil {
			log.Fatalf("karon-server: invalid --rbac-file %q: %v", *rbacFile, err)
		}
	}
	if *policyFile != "" {
		if _, _, err := server.LoadPolicyRulesStrict(*policyFile); err != nil {
			log.Fatalf("karon-server: invalid --policy-file %q: %v", *policyFile, err)
		}
	}
	if (*tlsCert != "" && *tlsKey == "") || (*tlsKey != "" && *tlsCert == "") {
		log.Fatalf("karon-server: partial TLS config detected — both --tls-cert and --tls-key are required")
	}
	if *tlsClientCA != "" && (*tlsCert == "" || *tlsKey == "") {
		log.Fatalf("karon-server: --tls-client-ca requires both --tls-cert and --tls-key")
	}

	authMgr := server.NewAuthManager(server.GoogleAuthConfig{
		IssuerURL:      *oidcIssuer,
		ProviderName:   *oidcProvider,
		ClientID:       *oidcClientID,
		ClientSecret:   *oidcClientSecret,
		RedirectURL:    *oidcRedirectURL,
		AllowedDomains: allowedDomains,
		SessionSecret:  os.Getenv("KARON_SESSION_SECRET"),
		DemoMode:       *seedDemo,
	})

	otlpExporter := server.NewOTLPExporter(*otlpEndpoint, *otlpHeaders)

	tlsSettings := server.ServerTLSConfig{
		CertFile:        *tlsCert,
		KeyFile:         *tlsKey,
		ClientCAFile:    *tlsClientCA,
		RequireAgentTLS: *mtlsRequireAgent,
	}
	tlsCfg, err := server.BuildServerTLSConfig(tlsSettings)
	if err != nil {
		log.Fatalf("karon-server: tls config error: %v", err)
	}
	if tlsSettings.RequireAgentTLS && !tlsSettings.MTLSEnabled() {
		log.Fatalf("karon-server: --mtls-require-agent requires --tls-cert, --tls-key, and --tls-client-ca")
	}

	serviceNowCfg := server.ServiceNowConfig{
		InstanceURL: os.Getenv("KARON_SERVICENOW_INSTANCE"),
		Username:    os.Getenv("KARON_SERVICENOW_USER"),
		Password:    os.Getenv("KARON_SERVICENOW_PASSWORD"),
	}
	dxCfg := server.DXConfig{
		BaseURL:  os.Getenv("KARON_DX_API_URL"),
		APIToken: os.Getenv("KARON_DX_API_TOKEN"),
	}
	teamsCfg := server.TeamsConfig{
		WebhookURL:     os.Getenv("KARON_TEAMS_WEBHOOK_URL"),
		ConsoleBaseURL: os.Getenv("KARON_CONSOLE_URL"),
	}
	jiraCfg := server.JiraConfig{
		BaseURL:    os.Getenv("KARON_JIRA_URL"),
		Email:      os.Getenv("KARON_JIRA_EMAIL"),
		APIToken:   os.Getenv("KARON_JIRA_TOKEN"),
		ProjectKey: os.Getenv("KARON_JIRA_PROJECT"),
		IssueType:  os.Getenv("KARON_JIRA_ISSUE_TYPE"),
	}
	pagerDutyCfg := server.PagerDutyConfig{
		RoutingKey: os.Getenv("KARON_PAGERDUTY_ROUTING_KEY"),
		EventsURL:  os.Getenv("KARON_PAGERDUTY_EVENTS_URL"),
	}
	if *enablePostgresRLS {
		if err := store.EnsurePostgresRLS(context.Background()); err != nil {
			log.Fatalf("karon-server --enable-postgres-rls: %v", err)
		}
		log.Printf("[karon-server] PostgreSQL Row-Level Security (RLS) tenant isolation policies verified")
	}
	var enrollCA *server.EnrollmentCA
	if *enrollCACert != "" || *enrollCAKey != "" {
		var caErr error
		enrollCA, caErr = server.LoadOrCreateEnrollmentCA(*enrollCACert, *enrollCAKey)
		if caErr != nil {
			log.Fatalf("karon-server enrollment CA error: %v", caErr)
		}
		log.Printf("[karon-server] 1-click agent mTLS enrollment CA ready (cn=%s)", enrollCA.Cert.Subject.CommonName)
	}

	srv := server.NewServerWithOptions(store, enricher, server.ServerOptions{
		APIKey:           *apiKey,
		ReadAPIKey:       *readAPIKey,
		CORSOrigin:       *corsOrigin,
		WebDir:           *webDir,
		PolicyFile:       *policyFile,
		RBACFile:         *rbacFile,
		WebhookURL:       *webhookURL,
		AuditLogPath:     *auditLog,
		RequireAgentMTLS: tlsSettings.RequireAgentTLS,
		TLSEnabled:       tlsSettings.Enabled(),
		MTLSEnabled:      tlsSettings.MTLSEnabled(),
		OTLPEnabled:      otlpExporter != nil,
		ServiceNow:       serviceNowCfg,
		DX:               dxCfg,
		Teams:            teamsCfg,
		Jira:             jiraCfg,
		PagerDuty:        pagerDutyCfg,
		Advisor:          advisor,
		Auth:             authMgr,
		Notifier:         notifier,
		EnrollmentCA:     enrollCA,
		HubSigningSecret: *hubSigningSecret,
		SCIMToken:        *scimToken,
	})
	defer srv.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Optional stdio Model Context Protocol (MCP) mode for local/air-gapped Claude Code & Copilot
	if *mcpStdio {
		if err := server.RunMCPStdio(ctx, srv, os.Stdin, os.Stdout); err != nil && ctx.Err() == nil {
			log.Fatalf("karon-server --mcp-stdio: %v", err)
		}
		return
	}

	// Warm up Anchore Grype vulnerability DB asynchronously on startup (if installed & enabled)
	enricher.WarmupGrypeDB(ctx)

	// Optional periodic endoflife.date lifecycle refresh (graceful offline fallback to embedded catalog)
	if *eolSyncInterval > 0 {
		log.Printf("[karon-server] periodic endoflife.date EOL catalog refresh enabled (every %s)", eolSyncInterval.String())
		go func() {
			refresh := func() {
				eCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
				n, err := server.RefreshEOLCatalogFromAPI(eCtx, os.Getenv("KARON_EOL_API_URL"), nil, nil)
				cancel()
				if err != nil {
					log.Printf("[karon-server] EOL catalog refresh warning: %v", err)
				} else if n > 0 {
					log.Printf("[karon-server] refreshed %d product lifecycle(s) from endoflife.date", n)
				}
			}
			refresh()
			ticker := time.NewTicker(*eolSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					refresh()
				}
			}
		}()
	}

	// Background periodic CVE + CISA KEV sync (coordinated via PostgreSQL advisory lock in multi-replica HA)
	if *cveSyncInterval > 0 {
		go func() {
			ticker := time.NewTicker(*cveSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					unlock, ok := store.TryAdvisoryLock(ctx, server.LockIDPeriodicCVESync)
					if !ok {
						continue
					}
					syncCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
					n, err := enricher.SyncAll(syncCtx)
					cancel()
					unlock()
					if err != nil {
						log.Printf("[karon-server] periodic CVE sync warning: %v", err)
					} else {
						log.Printf("[karon-server] periodic CVE sync complete: %d vuln links", n)
					}
				}
			}
		}()
	}

	// Background retention janitor (prunes stale ephemeral pods, decommissioned hosts, and expired snapshots)
	if *podTTL > 0 || *hostTTL > 0 || *snapshotRetention > 0 {
		go func() {
			ticker := time.NewTicker(15 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					unlock, ok := store.TryAdvisoryLock(ctx, server.LockIDPeriodicPrune)
					if !ok {
						continue
					}
					pruneCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
					res, err := store.PruneStaleData(pruneCtx, *hostTTL, *podTTL, *snapshotRetention)
					cancel()
					unlock()
					if err != nil {
						log.Printf("[karon-server] retention janitor warning: %v", err)
					} else if res.PrunedHosts > 0 || res.PrunedSnapshots > 0 || res.PrunedApps > 0 {
						log.Printf("[karon-server] retention janitor pruned hosts=%d apps=%d snapshots=%d",
							res.PrunedHosts, res.PrunedApps, res.PrunedSnapshots)
					}
				}
			}
		}()
	}

	// Optional scheduled Slack / Teams Executive Digest webhook (e.g. --digest-interval=168h)
	if *digestInterval > 0 && *webhookURL != "" {
		go func() {
			ticker := time.NewTicker(*digestInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					unlock, ok := store.TryAdvisoryLock(ctx, server.LockIDSlackDigest)
					if !ok {
						continue
					}
					dCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
					res, err := store.SendSlackDigest(dCtx, *webhookURL)
					cancel()
					unlock()
					if err != nil {
						log.Printf("[karon-server] scheduled Slack digest warning: %v", err)
					} else {
						log.Printf("[karon-server] scheduled Slack digest delivered: %s", res.DeliveryNote)
					}
				}
			}
		}()
	}

	// Optional scheduled GetDX catalog sync (coordinated via PostgreSQL advisory lock in multi-replica HA)
	if *dxSyncInterval > 0 && dxCfg.APIToken != "" {
		log.Printf("[karon-server] scheduled GetDX catalog sync enabled (every %s, HA advisory lock)", dxSyncInterval.String())
		go func() {
			ticker := time.NewTicker(*dxSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					sCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
					res, ran, err := store.RunScheduledDXSync(sCtx, dxCfg)
					cancel()
					if !ran {
						continue
					}
					if err != nil {
						log.Printf("[karon-server] scheduled GetDX sync warning: %v", err)
					} else if res != nil {
						log.Printf("[karon-server] scheduled GetDX sync complete: %s", res.SyncNote)
					}
				}
			}
		}()
	}

	// Optional scheduled ServiceNow CMDB/Incident sync (coordinated via PostgreSQL advisory lock in multi-replica HA)
	if *snowSyncInterval > 0 && serviceNowCfg.InstanceURL != "" && serviceNowCfg.Username != "" && serviceNowCfg.Password != "" {
		log.Printf("[karon-server] scheduled ServiceNow CMDB/Incident sync enabled (every %s, HA advisory lock)", snowSyncInterval.String())
		go func() {
			ticker := time.NewTicker(*snowSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					sCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
					res, ran, err := store.RunScheduledServiceNowSync(sCtx, serviceNowCfg)
					cancel()
					if !ran {
						continue
					}
					if err != nil {
						log.Printf("[karon-server] scheduled ServiceNow sync warning: %v", err)
					} else if res != nil {
						log.Printf("[karon-server] scheduled ServiceNow sync complete: %s", res.SyncNote)
					}
				}
			}
		}()
	}

	// Optional Multi-Enclave Spoke-to-Hub signed delta rollup relay
	if *hubURL != "" && *hubEnclaveID != "" && *hubSyncInterval > 0 {
		hubCfg := server.FederationHubConfig{
			HubURL:        *hubURL,
			EnclaveID:     *hubEnclaveID,
			Region:        *hubRegion,
			APIKey:        *hubAPIKey,
			SigningSecret: *hubSigningSecret,
		}
		log.Printf("[karon-server] multi-enclave spoke relay enabled (enclave=%s -> %s every %s)", hubCfg.EnclaveID, hubCfg.HubURL, hubSyncInterval.String())
		go func() {
			ticker := time.NewTicker(*hubSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					fCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
					b, err := store.ShipEnclaveRollup(fCtx, hubCfg, nil)
					cancel()
					if err != nil {
						log.Printf("[karon-server] enclave rollup ship warning: %v", err)
					} else if b != nil {
						log.Printf("[karon-server] shipped signed rollup enclave=%s snapshots=%d apps=%d", b.EnclaveID, len(b.Snapshots), b.AppsCount)
					}
				}
			}
		}()
	}

	// Optional OpenTelemetry OTLP/HTTP JSON metrics exporter (Datadog, Dynatrace, New Relic, Grafana Cloud, OTel Collector)
	if otlpExporter != nil && *otlpInterval > 0 {
		log.Printf("[karon-server] OpenTelemetry OTLP metrics export enabled -> %s (every %s)", otlpExporter.Endpoint, otlpInterval.String())
		go func() {
			ticker := time.NewTicker(*otlpInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					unlock, ok := store.TryAdvisoryLock(ctx, server.LockIDOTLPExport)
					if !ok {
						continue
					}
					oCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
					err := otlpExporter.PushOnce(oCtx, store)
					cancel()
					unlock()
					if err != nil {
						log.Printf("[karon-server] OTLP metrics export warning: %v", err)
					}
				}
			}
		}()
	}

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	scheme := "http"
	if tlsSettings.Enabled() {
		scheme = "https"
	}
	displayURL := scheme + "://" + *addr
	if len(*addr) > 0 && (*addr)[0] == ':' {
		displayURL = scheme + "://localhost" + *addr
	}
	go func() {
		log.Printf("[karon-server] v%s listening on %s (backend=%s, tls=%v, mtls=%v, audit_log=%v, web=%q, grype=%v, ai_llm=%v, read_auth=%v, pod_ttl=%s, host_ttl=%s, snap_retention=%s)",
			version.Normalized(), displayURL, store.Dialect(), tlsSettings.Enabled(), tlsSettings.MTLSEnabled(), *auditLog != "", *webDir, enricher.Status().GrypeAvailable, advisor.Enabled(), *readAPIKey != "",
			podTTL.String(), hostTTL.String(), snapshotRetention.String())
		var err error
		if tlsSettings.Enabled() {
			err = httpServer.ListenAndServeTLS("", "")
		} else {
			err = httpServer.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("karon-server: listen error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("[karon-server] shutting down...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutCtx)
}
