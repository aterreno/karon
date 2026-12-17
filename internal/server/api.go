package server

import (
	"compress/gzip"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

const (
	maxCompressedPayloadBytes   = 32 << 20 // 32 MiB wire payload limit
	maxDecompressedPayloadBytes = 64 << 20 // 64 MiB decompressed limit (prevents gzip bombs)
	maxProcessesPerSnapshot     = 5000     // Anti-DoS bound per host snapshot
	maxComponentsPerSnapshot    = 50000    // Anti-DoS bound per host snapshot
	maxFindingsPerSnapshot      = 5000
	maxTLSCertsPerSnapshot      = 2000
	maxOutboundConnsPerProcess  = 512
	defaultSyncCooldown         = 15 * time.Second
)

func validateSnapshotBounds(snap *model.Snapshot) error {
	if len(snap.Processes) > maxProcessesPerSnapshot {
		return fmt.Errorf("snapshot exceeds maximum process limit (%d)", maxProcessesPerSnapshot)
	}
	for _, p := range snap.Processes {
		if len(p.OutboundConns) > maxOutboundConnsPerProcess {
			return fmt.Errorf("process %s exceeds maximum outbound connection limit (%d)", p.Name, maxOutboundConnsPerProcess)
		}
	}
	if len(snap.SBOM.Components) > maxComponentsPerSnapshot {
		return fmt.Errorf("snapshot exceeds maximum SBOM component limit (%d)", maxComponentsPerSnapshot)
	}
	if len(snap.SecurityFindings) > maxFindingsPerSnapshot {
		return fmt.Errorf("snapshot exceeds maximum security findings limit (%d)", maxFindingsPerSnapshot)
	}
	if len(snap.TLSCerts) > maxTLSCertsPerSnapshot {
		return fmt.Errorf("snapshot exceeds maximum TLS certificate limit (%d)", maxTLSCertsPerSnapshot)
	}
	return nil
}

func sanitizeDownloadFilename(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else if r == ':' || r == '/' || r == ' ' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		return "karon-export"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// ServerOptions configures HTTP security, CORS, static UI serving, AI advisor, Google SSO, policy rules, RBAC, mTLS, SIEM audit logging, and operational integrations.
type ServerOptions struct {
	APIKey           string              // Optional Bearer token required for agent ingestion (POST /api/v1/snapshots)
	ReadAPIKey       string              // Optional Bearer token required for read APIs, /metrics, and manual CVE sync
	CORSOrigin       string              // Allowed Access-Control-Allow-Origin (empty disables CORS headers)
	WebDir           string              // Optional directory containing built frontend SPA assets
	PolicyFile       string              // Optional YAML file overriding built-in runtime governance policy rules
	RBACFile         string              // Optional YAML file defining Google SSO RBAC roles & team scopes
	WebhookURL       string              // Optional Slack / MS Teams webhook URL for alerts & executive digests
	ServiceNow       ServiceNowConfig    // Optional live ServiceNow REST credentials (zero creds required for preview)
	DX               DXConfig            // Optional live DX (getdx.com) Web API credentials for catalog upsert
	Teams            TeamsConfig         // Optional Microsoft Teams Adaptive Card webhook configuration
	Jira             JiraConfig          // Optional Jira remediation epic/issue sync configuration
	PagerDuty        PagerDutyConfig     // Optional PagerDuty Events API v2 KEV escalation configuration
	AuditLogPath     string              // Optional append-only SHA-256 hash-chained JSONL SIEM audit log file path
	RequireAgentMTLS bool                // Require a verified mTLS client certificate on agent ingest & CI gate endpoints
	TLSEnabled       bool                // True when karon-server is serving HTTPS
	MTLSEnabled      bool                // True when karon-server has a client CA pool configured for mTLS
	OTLPEnabled      bool                // True when OpenTelemetry OTLP metrics export is active
	SyncCooldown     time.Duration       // Minimum interval between manual /vulnerabilities/sync triggers (0 = 15s default, <0 = disabled)
	Advisor          *RemediationAdvisor // Optional remediation & AI modernization advisor
	Auth             *AuthManager        // Optional OAuth2/OIDC SSO manager (Google, Entra ID, Okta, Keycloak)
	Notifier         *AlertNotifier      // Optional shared webhook notifier for KEV, shadow drift, TLS & mTLS expiry alerts
	TenantResolver   TenantResolver      // Optional multi-tenant request resolver hook for commercial/SaaS control planes (defaults to "default")
	EnrollmentCA     *EnrollmentCA       // Optional internal CA for 1-click agent enrollment tokens & zero-restart mTLS cert rotation
	HubSigningSecret string              // Optional HMAC-SHA256 signing secret verifying multi-enclave federation rollups
	SCIMToken        string              // Optional Bearer token enabling SCIM 2.0 /scim/v2/Users & /Groups dynamic RBAC sync
}

// Server wires HTTP routes to Store and CVEEnricher.
type Server struct {
	store             *Store
	enricher          *CVEEnricher
	advisor           *RemediationAdvisor
	auth              *AuthManager
	notifier          *AlertNotifier
	rbac              *RBACEngine
	audit             *AuditLogger
	policyRules       []PolicyRule
	policySource      string
	webhookURL        string
	serviceNow        ServiceNowConfig
	dx                DXConfig
	teams             TeamsConfig
	jira              JiraConfig
	pagerDuty         PagerDutyConfig
	tenantResolver    TenantResolver
	enrollCA          *EnrollmentCA
	hubSigningSecret  string
	scimToken         string
	apiKey            string
	readAPIKey        string
	corsOrigin        string
	webDir            string
	absWebDir         string
	requireAgentMTLS  bool
	tlsEnabled        bool
	mtlsEnabled       bool
	otlpEnabled       bool
	syncCooldown      time.Duration
	syncMu            sync.Mutex
	lastManualSync    time.Time
	queryLimiter      *ipRateLimiter
	authLimiter       *ipRateLimiter
	ingestSem         chan struct{}
	ingestedSnapshots atomic.Int64
	mux               *http.ServeMux
}

// NewServer constructs a Server using basic options (kept for backward compatibility).
func NewServer(store *Store, enricher *CVEEnricher, apiKey, webDir string) *Server {
	return NewServerWithOptions(store, enricher, ServerOptions{
		APIKey: apiKey,
		WebDir: webDir,
	})
}

// NewServerWithOptions constructs a production-hardened Server with explicit auth, CORS, mTLS, audit logging, and rate-limit policies.
func NewServerWithOptions(store *Store, enricher *CVEEnricher, opts ServerOptions) *Server {
	cooldown := opts.SyncCooldown
	if cooldown == 0 {
		cooldown = defaultSyncCooldown
	}
	advisor := opts.Advisor
	if advisor == nil {
		advisor = NewRemediationAdvisor(LLMConfig{})
	}
	authMgr := opts.Auth
	if authMgr == nil {
		authMgr = NewAuthManager(GoogleAuthConfig{})
	}
	absWeb := ""
	if opts.WebDir != "" {
		if resolved, err := filepath.Abs(opts.WebDir); err == nil {
			absWeb = resolved
		}
	}
	policyRules, policySource := LoadPolicyRules(opts.PolicyFile)
	rbacEngine := LoadRBAC(opts.RBACFile)
	auditLog, err := NewAuditLogger(opts.AuditLogPath)
	if err != nil {
		log.Printf("[karon-server] audit log file init warning (%s): %v — falling back to in-memory ring buffer", opts.AuditLogPath, err)
		auditLog, _ = NewAuditLogger("")
	}
	notifier := opts.Notifier
	if notifier == nil && strings.TrimSpace(opts.WebhookURL) != "" {
		notifier = NewAlertNotifier(opts.WebhookURL)
	}
	s := &Server{
		store:            store,
		enricher:         enricher,
		advisor:          advisor,
		auth:             authMgr,
		notifier:         notifier,
		rbac:             rbacEngine,
		audit:            auditLog,
		policyRules:      policyRules,
		policySource:     policySource,
		webhookURL:       strings.TrimSpace(opts.WebhookURL),
		serviceNow:       opts.ServiceNow,
		dx:               opts.DX,
		teams:            opts.Teams,
		jira:             opts.Jira,
		pagerDuty:        opts.PagerDuty,
		tenantResolver:   opts.TenantResolver,
		enrollCA:         opts.EnrollmentCA,
		hubSigningSecret: strings.TrimSpace(opts.HubSigningSecret),
		scimToken:        strings.TrimSpace(opts.SCIMToken),
		apiKey:           opts.APIKey,
		readAPIKey:       opts.ReadAPIKey,
		corsOrigin:       strings.TrimSpace(opts.CORSOrigin),
		webDir:           opts.WebDir,
		absWebDir:        absWeb,
		requireAgentMTLS: opts.RequireAgentMTLS,
		tlsEnabled:       opts.TLSEnabled,
		mtlsEnabled:      opts.MTLSEnabled,
		otlpEnabled:      opts.OTLPEnabled,
		syncCooldown:     cooldown,
		queryLimiter:     newIPRateLimiter(20, 60),
		authLimiter:      newIPRateLimiter(5, 20),
		ingestSem:        make(chan struct{}, maxConcurrentIngests),
		mux:              http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// Close releases optional server resources such as the append-only SIEM audit log handle.
func (s *Server) Close() error {
	if s.audit != nil {
		return s.audit.Close()
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Baseline HTTP security headers
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
	if isSecureRequest(r) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}

	// Explicit opt-in CORS (no implicit wildcard * in production)
	if s.corsOrigin != "" {
		w.Header().Set("Access-Control-Allow-Origin", s.corsOrigin)
		if s.corsOrigin != "*" {
			w.Header().Add("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Content-Encoding, X-Karon-Demo-Role")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	} else if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Defense-in-depth CSRF Origin / Sec-Fetch-Site verification for browser cookie-authenticated mutations
	if err := verifyMutationCSRF(r, s.corsOrigin); err != nil {
		s.audit.Record(AuditEvent{
			Action:   "auth.csrf_blocked",
			Actor:    s.requestActor(r),
			SourceIP: requestSourceIP(r),
			Target:   r.Method + " " + r.URL.Path,
			Status:   "denied",
			Details:  map[string]any{"reason": err.Error()},
		})
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	// Multi-tenant context propagation (defaults to "default" in single-tenant OSS; pluggable for Karon Cloud)
	if s.tenantResolver != nil {
		r = r.WithContext(WithTenant(r.Context(), s.tenantResolver(r)))
	}

	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	// Health & auth status endpoints remain open for probes and SPA login discovery
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/auth/me", s.handleAuthMe)
	s.mux.HandleFunc("GET /auth/google/login", s.withRateLimit(s.authLimiter, s.auth.HandleGoogleLogin))
	s.mux.HandleFunc("GET /auth/google/callback", s.withRateLimit(s.authLimiter, s.auth.HandleGoogleCallback))
	s.mux.HandleFunc("GET /auth/oidc/login", s.withRateLimit(s.authLimiter, s.auth.HandleGoogleLogin))
	s.mux.HandleFunc("GET /auth/oidc/callback", s.withRateLimit(s.authLimiter, s.auth.HandleGoogleCallback))
	s.mux.HandleFunc("POST /auth/logout", s.auth.HandleLogout)

	// Agent ingestion (protected by APIKey when configured)
	s.mux.HandleFunc("POST /api/v1/snapshots", s.handleIngestSnapshot)

	// Prometheus metrics & read/query APIs (protected by OIDC SSO session or ReadAPIKey when configured)
	s.mux.HandleFunc("GET /api/v1/agents", s.withReadAuth(s.handleListAgents))
	s.mux.HandleFunc("GET /metrics", s.withRateLimit(s.queryLimiter, s.withReadAuth(s.handleMetrics)))
	s.mux.HandleFunc("GET /api/v1/overview", s.withReadAuth(s.handleOverview))
	s.mux.HandleFunc("GET /api/v1/apps", s.withReadAuth(s.handleListApps))
	s.mux.HandleFunc("GET /api/v1/apps/{id}", s.withReadAuth(s.handleGetApp))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/sbom", s.withReadAuth(s.handleGetAppSBOM))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/sbom-diff", s.withReadAuth(s.handleGetAppSBOMDiff))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/remediation", s.withReadAuth(s.handleGetAppRemediation))
	s.mux.HandleFunc("GET /api/v1/remediation/impact", s.withReadAuth(s.handleRemediationImpact))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/backstage", s.withReadAuth(s.handleGetAppBackstage))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/renovate", s.withReadAuth(s.handleGetAppRenovate))
	s.mux.HandleFunc("GET /api/v1/apps/{id}/ai-prompts", s.withReadAuth(s.handleGetAppAIPrompts))
	s.mux.HandleFunc("GET /api/v1/renovate-preset.json", s.withReadAuth(s.handleOrgRenovatePreset))
	s.mux.HandleFunc("POST /api/v1/mcp", s.withRateLimit(s.queryLimiter, s.withReadAuth(s.handleMCP)))
	s.mux.HandleFunc("GET /api/v1/audit", s.withReadAuth(s.handleListAudit))
	s.mux.HandleFunc("GET /api/v1/search", s.withRateLimit(s.queryLimiter, s.withReadAuth(s.handleGlobalSearch)))
	s.mux.HandleFunc("GET /api/v1/licenses", s.withReadAuth(s.handleListLicenses))
	s.mux.HandleFunc("GET /api/v1/scorecards", s.withReadAuth(s.handleScorecards))
	s.mux.HandleFunc("GET /api/v1/policies/evaluate", s.withReadAuth(s.handleEvaluatePolicies))
	s.mux.HandleFunc("POST /api/v1/policies/evaluate-snapshot", s.withRateLimit(s.queryLimiter, s.handleEvaluateCandidateSnapshot))
	s.mux.HandleFunc("GET /api/v1/topology", s.withReadAuth(s.handleTopology))
	s.mux.HandleFunc("GET /api/v1/posture", s.withReadAuth(s.handlePosture))
	s.mux.HandleFunc("GET /api/v1/vex", s.withReadAuth(s.handleListVEX))
	s.mux.HandleFunc("POST /api/v1/vex", s.withReadAuth(s.handleUpsertVEX))
	s.mux.HandleFunc("DELETE /api/v1/vex/{id}", s.withReadAuth(s.handleDeleteVEX))
	s.mux.HandleFunc("GET /api/v1/briefing", s.withReadAuth(s.handleBriefing))
	s.mux.HandleFunc("GET /api/v1/integrations/slack/digest", s.withReadAuth(s.handleSlackDigest))
	s.mux.HandleFunc("POST /api/v1/integrations/slack/digest", s.withReadAuth(s.handleSendSlackDigest))
	s.mux.HandleFunc("GET /api/v1/integrations/servicenow/preview", s.withReadAuth(s.handleServiceNowPreview))
	s.mux.HandleFunc("POST /api/v1/integrations/servicenow/sync", s.withReadAuth(s.handleServiceNowSync))
	s.mux.HandleFunc("POST /api/v1/integrations/dx/sync", s.withReadAuth(s.handleDXSync))
	s.mux.HandleFunc("GET /api/v1/integrations/teams/digest", s.withReadAuth(s.handleTeamsDigest))
	s.mux.HandleFunc("POST /api/v1/integrations/teams/digest", s.withReadAuth(s.handleSendTeamsDigest))
	s.mux.HandleFunc("GET /api/v1/integrations/jira/preview", s.withReadAuth(s.handleJiraPreview))
	s.mux.HandleFunc("POST /api/v1/integrations/jira/sync", s.withReadAuth(s.handleJiraSync))
	s.mux.HandleFunc("GET /api/v1/integrations/pagerduty/preview", s.withReadAuth(s.handlePagerDutyPreview))
	s.mux.HandleFunc("POST /api/v1/integrations/pagerduty/trigger", s.withReadAuth(s.handlePagerDutyTrigger))

	// 1-Click Agent Enrollment & Automated mTLS Rotation (v2.0)
	s.mux.HandleFunc("POST /api/v1/enrollment/tokens", s.withReadAuth(s.handleCreateEnrollmentToken))
	s.mux.HandleFunc("POST /api/v1/enrollment/enroll", s.withRateLimit(s.authLimiter, s.handleAgentEnroll))
	s.mux.HandleFunc("POST /api/v1/enrollment/rotate", s.withRateLimit(s.authLimiter, s.handleAgentCertRotate))

	// Multi-Enclave Hub-and-Spoke Federation (v2.0)
	s.mux.HandleFunc("POST /api/v1/federation/rollup", s.handleFederationRollupIngest)
	s.mux.HandleFunc("GET /api/v1/federation/enclaves", s.withReadAuth(s.handleListFederationEnclaves))

	// Enterprise SCIM 2.0 Provisioning & Dynamic Group-to-RBAC Sync (v2.0)
	s.mux.HandleFunc("GET /scim/v2/Users", s.withSCIMAuth(s.handleSCIMListUsers))
	s.mux.HandleFunc("POST /scim/v2/Users", s.withSCIMAuth(s.handleSCIMCreateUser))
	s.mux.HandleFunc("GET /scim/v2/Users/{id}", s.withSCIMAuth(s.handleSCIMGetUser))
	s.mux.HandleFunc("PUT /scim/v2/Users/{id}", s.withSCIMAuth(s.handleSCIMUpdateUser))
	s.mux.HandleFunc("PATCH /scim/v2/Users/{id}", s.withSCIMAuth(s.handleSCIMPatchUser))
	s.mux.HandleFunc("DELETE /scim/v2/Users/{id}", s.withSCIMAuth(s.handleSCIMDeleteUser))
	s.mux.HandleFunc("GET /scim/v2/Groups", s.withSCIMAuth(s.handleSCIMListGroups))
	s.mux.HandleFunc("POST /scim/v2/Groups", s.withSCIMAuth(s.handleSCIMCreateGroup))
	s.mux.HandleFunc("PUT /scim/v2/Groups/{id}", s.withSCIMAuth(s.handleSCIMUpdateGroup))
	s.mux.HandleFunc("DELETE /scim/v2/Groups/{id}", s.withSCIMAuth(s.handleSCIMDeleteGroup))
	s.mux.HandleFunc("GET /api/v1/runtimes", s.withReadAuth(s.handleListRuntimes))
	s.mux.HandleFunc("GET /api/v1/legacy", s.withReadAuth(s.handleListLegacyRadar))
	s.mux.HandleFunc("GET /api/v1/changes", s.withReadAuth(s.handleListChanges))
	s.mux.HandleFunc("GET /api/v1/certificates", s.withReadAuth(s.handleListCertificates))
	s.mux.HandleFunc("GET /api/v1/compliance", s.withReadAuth(s.handleCompliance))
	s.mux.HandleFunc("GET /api/v1/export/inventory.csv", s.withReadAuth(s.handleExportInventoryCSV))
	s.mux.HandleFunc("GET /api/v1/hosts", s.withReadAuth(s.handleListHosts))
	s.mux.HandleFunc("GET /api/v1/components", s.withReadAuth(s.handleListComponents))
	s.mux.HandleFunc("GET /api/v1/vulnerabilities", s.withReadAuth(s.handleListVulnerabilities))
	s.mux.HandleFunc("GET /api/v1/vulnerabilities/status", s.withReadAuth(s.handleSyncStatus))
	s.mux.HandleFunc("POST /api/v1/vulnerabilities/sync", s.withReadAuth(s.handleSyncVulnerabilities))

	// Static SPA web UI fallback
	s.mux.HandleFunc("/", s.handleSPA)
}

func validBearerToken(authHeader, expected string) bool {
	if expected == "" {
		return true
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return false
	}
	provided := authHeader[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func (s *Server) withReadAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Allow programmatic callers with valid ReadAPIKey (e.g. Prometheus scraper or CI)
		if s.readAPIKey != "" && validBearerToken(r.Header.Get("Authorization"), s.readAPIKey) {
			next(w, r)
			return
		}
		// If Google/OIDC SSO is enabled, require a verified signed session cookie & enforce instant SCIM deprovisioning
		if s.auth.Enabled() {
			if user := s.auth.CurrentUser(r); user != nil {
				if _, _, revoked := s.store.ResolveSCIMAccess(r.Context(), user.Email); revoked {
					writeError(w, http.StatusForbidden, "account deprovisioned via SCIM")
					return
				}
				next(w, r)
				return
			}
			writeError(w, http.StatusUnauthorized, "google sso authentication required")
			return
		}
		// Otherwise enforce ReadAPIKey if configured (demo mode when both are empty)
		if s.readAPIKey != "" {
			writeError(w, http.StatusUnauthorized, "invalid read api key")
			return
		}
		next(w, r)
	}
}

func (s *Server) accessContext(r *http.Request) AccessContext {
	// Programmatic ReadAPIKey bearer tokens (e.g. Prometheus scraper, MCP client, SIEM audit pull)
	// receive read-only security_auditor access (never admin writes!) when no SSO user cookie is present.
	if s.readAPIKey != "" && s.auth.CurrentUser(r) == nil && validBearerToken(r.Header.Get("Authorization"), s.readAPIKey) {
		return AccessContext{
			Role:        "security_auditor",
			CanAdmin:    false,
			CanWriteVEX: false,
			RBACEnabled: true,
		}
	}
	user := s.auth.CurrentUser(r)
	if s.auth.Enabled() && user != nil {
		if scimAcc, found, revoked := s.store.ResolveSCIMAccess(r.Context(), user.Email); revoked || found {
			return scimAcc
		}
	}
	return s.rbac.Resolve(r, user, s.auth.Enabled())
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	st := s.auth.Status(r)
	acc := s.accessContext(r)
	st.Role = acc.Role
	st.AllowedTeams = acc.AllowedTeams
	st.CanAdmin = acc.CanAdmin
	st.CanWriteVEX = acc.CanWriteVEX
	st.RBACEnabled = acc.RBACEnabled
	st.IsDemoOverride = acc.IsDemoOverride
	// Only expose distinct team names in open / demo preview mode (never when SSO or ReadAPIKey auth is active).
	if !s.auth.Enabled() && s.readAPIKey == "" {
		st.AvailableTeams = s.store.ListDistinctTeams(r.Context())
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) requireAdminRole(w http.ResponseWriter, r *http.Request, action string) (AccessContext, bool) {
	acc := s.accessContext(r)
	if !acc.CanAdmin {
		s.audit.Record(AuditEvent{
			Action:   "auth.denied",
			Actor:    s.requestActor(r),
			Role:     acc.Role,
			SourceIP: requestSourceIP(r),
			Target:   action,
			Status:   "denied",
		})
		writeError(w, http.StatusForbidden, "current RBAC role ("+acc.Role+") cannot execute "+action+"; admin role required")
		return acc, false
	}
	return acc, true
}

func (s *Server) requestActor(r *http.Request) string {
	if cn, ok := verifiedClientCertIdentity(r); ok {
		return "mtls:" + cn
	}
	if u := s.auth.CurrentUser(r); u != nil && u.Email != "" {
		return u.Email
	}
	if r != nil && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return "api-token"
	}
	return "demo-user"
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "ok",
		"version":            version.Normalized(),
		"db_backend":         s.store.Dialect(),
		"schema_version":     s.store.SchemaVersion(r.Context()),
		"ha_locks_enabled":   s.store.Dialect() == string(dialectPostgres),
		"sso_enabled":        s.auth.Enabled(),
		"oidc_provider":      s.auth.Provider(),
		"ai_remediation_llm": s.advisor.Enabled(),
		"tls_enabled":        s.tlsEnabled,
		"mtls_enabled":       s.mtlsEnabled,
		"otlp_enabled":       s.otlpEnabled,
		"audit_log_file":     s.audit.FileEnabled(),
		"mcp_enabled":        true,
		"time":               time.Now().UTC().Format(time.RFC3339),
		"cve":                s.enricher.Status(),
	})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	fleet, err := s.store.ListAgentHealth(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	fleet, err = s.store.FilterAgentsForAccess(r.Context(), fleet, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, fleet)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if acc.RBACEnabled && acc.Role != "admin" && acc.Role != "security_auditor" {
		writeError(w, http.StatusForbidden, "prometheus metrics require admin, security_auditor, or read-api-key role")
		return
	}
	ov, err := s.store.GetOverview(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to gather metrics")
		return
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder
	writeGauge := func(name, help string, val int64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, val)
	}
	writeGauge("karon_apps_total", "Total tracked applications in Karon inventory", int64(ov.TotalApps))
	writeGauge("karon_hosts_total", "Total tracked hosts, VMs, containers, and mainframes", int64(ov.TotalHosts))
	writeGauge("karon_processes_total", "Total live runtime processes currently discovered", int64(ov.TotalProcesses))
	writeGauge("karon_components_total", "Total SBOM components tracked across hosts", int64(ov.TotalComponents))
	writeGauge("karon_eol_processes_total", "Live processes running an end-of-life runtime version", int64(ov.EOLProcesses))
	writeGauge("karon_eol_hosts_total", "Hosts running an end-of-life operating system", int64(ov.EOLHosts))
	writeGauge("karon_shadow_processes_total", "Unmapped or shadow IT processes detected", int64(ov.ShadowProcesses))
	writeGauge("karon_legacy_processes_total", "Processes with legacy deployment artifacts (>1 year old)", int64(ov.LegacyProcesses))
	writeGauge("karon_unique_cves_total", "Distinct CVEs currently affecting deployed components", int64(ov.UniqueCVEs))
	writeGauge("karon_kev_vulnerabilities_total", "Actively exploited CISA KEV vulnerabilities currently affecting deployed components", int64(ov.KEVCount))
	writeGauge("karon_exploitable_cves_total", "High-likelihood exploitable CVEs (CISA KEV or EPSS >= 10%)", int64(ov.ExploitableCVEs))
	writeGauge("karon_tls_certs_expiring_total", "Discovered TLS certificates expiring within 30 days", int64(ov.ExpiringCerts))
	writeGauge("karon_tls_certs_expired_total", "Discovered TLS certificates already expired", int64(ov.ExpiredCerts))
	writeGauge("karon_high_risk_licenses_total", "Deployed SBOM components carrying high-risk copyleft or source-available licenses", int64(ov.HighRiskLicenses))
	writeGauge("karon_posture_findings_total", "Live runtime hardening and misconfiguration findings across the estate", int64(ov.PostureFindings))
	writeGauge("karon_active_vex_total", "Active non-expired OpenVEX vulnerability triage statements", int64(ov.ActiveVEXCount))

	if sc, err := s.store.GetScorecards(r.Context()); err == nil && sc != nil {
		writeGauge("karon_org_hygiene_score", "Organization-wide runtime hygiene score (0-100)", int64(sc.OrgScore))
	}
	if pol, err := s.store.EvaluatePolicies(r.Context(), s.policyRules, s.policySource, "", "high"); err == nil && pol != nil {
		writeGauge("karon_policy_violations_total", "Active runtime governance policy violations across the estate", int64(pol.TotalViolations))
	}
	if topo, err := s.store.GetServiceTopology(r.Context()); err == nil && topo != nil {
		writeGauge("karon_attack_paths_total", "Live blast-radius attack paths from exposed/KEV workloads to Tier-1 services or datastores", int64(len(topo.AttackPaths)))
	}
	if fleet, err := s.store.ListAgentHealth(r.Context()); err == nil && fleet != nil {
		writeGauge("karon_agents_online_total", "Connected healthy Karon agents seen within 10 minutes", int64(fleet.OnlineAgents))
		writeGauge("karon_agents_stale_total", "Stale or offline Karon agents needing attention", int64(fleet.StaleAgents+fleet.OfflineAgents))
		writeGauge("karon_agents_mtls_expiring_total", "Agents with mTLS client certificates expiring within 30 days or already expired", int64(fleet.MTLSExpiringSoon+fleet.MTLSExpired))
		writeGauge("karon_agents_version_drift_total", "Connected agents running a different version than karon-server", int64(fleet.VersionDriftAgents))
	}

	fmt.Fprintf(&b, "# HELP karon_vulnerabilities_total Vulnerability instances grouped by severity\n# TYPE karon_vulnerabilities_total gauge\n")
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"} {
		fmt.Fprintf(&b, "karon_vulnerabilities_total{severity=%q} %d\n", sev, ov.SeverityCounts[sev])
	}

	fmt.Fprintf(&b, "# HELP karon_snapshots_ingested_total Total agent snapshots ingested since server start\n# TYPE karon_snapshots_ingested_total counter\nkaron_snapshots_ingested_total %d\n",
		s.ingestedSnapshots.Load())

	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) withRateLimit(lim *ipRateLimiter, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if lim != nil && !lim.Allow(requestSourceIP(r)) {
			w.Header().Set("Retry-After", "2")
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded; retry shortly")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleIngestSnapshot(w http.ResponseWriter, r *http.Request) {
	// Bound concurrent snapshot decodes to protect server memory under fleet burst storms
	select {
	case s.ingestSem <- struct{}{}:
		defer func() { <-s.ingestSem }()
	default:
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusTooManyRequests, "server busy processing snapshots; retry shortly")
		return
	}
	certCN, certNotAfter, certOK := verifiedClientCertInfo(r)
	if s.requireAgentMTLS && !certOK {
		s.audit.Record(AuditEvent{
			Action:   "auth.denied",
			Actor:    "anonymous-agent",
			SourceIP: requestSourceIP(r),
			Target:   "POST /api/v1/snapshots",
			Status:   "denied",
			Details:  map[string]any{"reason": "missing_or_unverified_mtls_client_cert"},
		})
		writeError(w, http.StatusUnauthorized, "valid mTLS client certificate required for agent ingestion")
		return
	}
	if !validBearerToken(r.Header.Get("Authorization"), s.apiKey) {
		s.audit.Record(AuditEvent{
			Action:   "auth.denied",
			Actor:    firstNonEmpty(certCN, "anonymous-agent"),
			SourceIP: requestSourceIP(r),
			Target:   "POST /api/v1/snapshots",
			Status:   "denied",
			Details:  map[string]any{"reason": "invalid_api_key"},
		})
		writeError(w, http.StatusUnauthorized, "invalid api key")
		return
	}

	wireLimited := &io.LimitedReader{R: r.Body, N: maxCompressedPayloadBytes + 1}
	var reader io.Reader = wireLimited
	var decompLimited *io.LimitedReader

	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(wireLimited)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		defer gz.Close()
		decompLimited = &io.LimitedReader{R: gz, N: maxDecompressedPayloadBytes + 1}
		reader = decompLimited
	}

	var snap model.Snapshot
	err := json.NewDecoder(reader).Decode(&snap)
	if wireLimited.N == 0 {
		writeError(w, http.StatusRequestEntityTooLarge, "snapshot payload exceeds 32MB compressed limit")
		return
	}
	if decompLimited != nil && decompLimited.N == 0 {
		writeError(w, http.StatusRequestEntityTooLarge, "decompressed snapshot payload exceeds 64MB limit")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid snapshot JSON: "+err.Error())
		return
	}
	if err := validateSnapshotBounds(&snap); err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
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
	_ = s.store.RecordAgentHeartbeat(r.Context(), &snap, appID, certCN, certNotAfter)
	s.ingestedSnapshots.Add(1)
	ingestActor := snap.AgentID
	if certOK {
		ingestActor = "mtls:" + certCN
	}
	s.audit.Record(AuditEvent{
		Action:   "snapshot.ingested",
		Actor:    ingestActor,
		Role:     "agent",
		SourceIP: requestSourceIP(r),
		Target:   appID,
		Status:   "ok",
		Details: map[string]any{
			"agent_id":   snap.AgentID,
			"hostname":   snap.Host.Hostname,
			"processes":  len(snap.Processes),
			"components": len(snap.SBOM.Components),
			"mtls":       certOK,
		},
	})

	log.Printf("[karon-server] ingested snapshot agent=%s app=%s host=%s procs=%d components=%d",
		snap.AgentID, appID, snap.Host.Hostname, len(snap.Processes), len(snap.SBOM.Components))

	// Fire non-blocking real-time drift & expiry webhook alerts (shadow workloads, expiring TLS <=14d, expiring mTLS <=30d)
	if s.notifier != nil {
		if opAlerts := EvaluateSnapshotAlerts(&snap, certCN, certNotAfter, time.Now().UTC()); len(opAlerts) > 0 {
			go func(alerts []OperationalAlert) {
				aCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if sent, aerr := s.notifier.NotifyOperationalAlerts(aCtx, alerts); aerr != nil {
					log.Printf("[karon-server] drift/expiry webhook warning: %v", aerr)
				} else if sent > 0 {
					log.Printf("[karon-server] dispatched %d drift/expiry webhook alert(s)", sent)
				}
			}(opAlerts)
		}
	}

	// Trigger debounced background CVE enrichment (OSV.dev + serialized Grype)
	s.enricher.TriggerAsyncSync()

	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":     "accepted",
		"app_id":     appID,
		"processes":  len(snap.Processes),
		"components": len(snap.SBOM.Components),
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ov, err := s.store.GetOverviewForAccess(r.Context(), s.accessContext(r))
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
	acc := s.accessContext(r)
	if len(acc.AllowedTeams) > 0 {
		filtered := make([]AppSummary, 0, len(apps))
		for _, a := range apps {
			if acc.CanAccessTeam(a.Team) {
				filtered = append(filtered, a)
			}
		}
		apps = filtered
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
	acc := s.accessContext(r)
	if !acc.CanAccessTeam(detail.App.Team) {
		writeError(w, http.StatusForbidden, "team scope prohibits viewing this application")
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
	detail, err := s.store.GetAppDetail(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !s.accessContext(r).CanAccessTeam(detail.App.Team) {
		writeError(w, http.StatusForbidden, "team scope prohibits viewing this application's SBOM")
		return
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
	safeName := sanitizeDownloadFilename(appID)
	w.Header().Set("Content-Disposition", `attachment; filename="sbom-`+safeName+`.cdx.json"`)
	writeJSON(w, http.StatusOK, bom)
}

func (s *Server) handleGetAppSBOMDiff(w http.ResponseWriter, r *http.Request) {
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
	if !s.accessContext(r).CanAccessTeam(detail.App.Team) {
		writeError(w, http.StatusForbidden, "team scope prohibits viewing this application's SBOM drift diff")
		return
	}
	diff, err := s.store.GetAppSBOMDiff(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, diff)
}

func (s *Server) handleRemediationImpact(w http.ResponseWriter, r *http.Request) {
	limit := 5
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	resp, err := s.store.SimulateRemediationImpact(r.Context(), s.accessContext(r), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetAppRemediation(w http.ResponseWriter, r *http.Request) {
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
	if !s.accessContext(r).CanAccessTeam(detail.App.Team) {
		writeError(w, http.StatusForbidden, "team scope prohibits viewing this application's remediation plan")
		return
	}
	brief := s.advisor.Generate(r.Context(), detail)
	writeJSON(w, http.StatusOK, brief)
}

func (s *Server) handleGetAppBackstage(w http.ResponseWriter, r *http.Request) {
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
	if !s.accessContext(r).CanAccessTeam(detail.App.Team) {
		writeError(w, http.StatusForbidden, "team scope prohibits exporting this application's Backstage manifest")
		return
	}
	doc, err := s.store.RenderBackstageCatalogYAML(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="catalog-info.yaml"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(doc))
}

func (s *Server) handleGetAppRenovate(w http.ResponseWriter, r *http.Request) {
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
	if !s.accessContext(r).CanAccessTeam(detail.App.Team) {
		writeError(w, http.StatusForbidden, "team scope prohibits exporting this application's Renovate config")
		return
	}
	kit, err := s.store.GenerateAIFixKit(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="renovate.json"`)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(kit.RenovateJSON + "\n"))
}

func (s *Server) handleGetAppAIPrompts(w http.ResponseWriter, r *http.Request) {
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
	if !s.accessContext(r).CanAccessTeam(detail.App.Team) {
		writeError(w, http.StatusForbidden, "team scope prohibits generating AI fix prompts for this application")
		return
	}
	kit, err := s.store.GenerateAIFixKit(r.Context(), appID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "application not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, kit)
}

func (s *Server) handleOrgRenovatePreset(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	team := strings.TrimSpace(r.URL.Query().Get("team"))
	if team != "" && !acc.CanAccessTeam(team) {
		writeError(w, http.StatusForbidden, "team scope prohibits exporting another team's Renovate preset")
		return
	}
	_, rawJSON, err := s.store.GenerateOrgRenovatePreset(r.Context(), team, acc.AllowedTeams)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="renovate-preset.json"`)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(rawJSON + "\n"))
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if acc.RBACEnabled && acc.Role != "admin" && acc.Role != "security_auditor" {
		s.audit.Record(AuditEvent{
			Action:   "auth.denied",
			Actor:    s.requestActor(r),
			Role:     acc.Role,
			SourceIP: requestSourceIP(r),
			Target:   "GET /api/v1/audit",
			Status:   "denied",
		})
		writeError(w, http.StatusForbidden, "audit log requires admin or security_auditor RBAC role")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	actionFilter := q.Get("action")
	if strings.EqualFold(q.Get("format"), "jsonl") || strings.EqualFold(q.Get("format"), "ndjson") {
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		if q.Get("download") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="karon-audit.jsonl"`)
		}
		w.WriteHeader(http.StatusOK)
		_ = s.audit.WriteJSONL(w, actionFilter, limit)
		return
	}
	events := s.audit.List(actionFilter, limit, false)
	chainOK := VerifyAuditChain(s.audit.List("", defaultAuditRingCapacity, true)) == nil
	writeJSON(w, http.StatusOK, map[string]any{
		"file_sink_enabled": s.audit.FileEnabled(),
		"chain_verified":    chainOK,
		"total_events":      len(events),
		"events":            events,
	})
}

func (s *Server) handleGlobalSearch(w http.ResponseWriter, r *http.Request) {
	resp, err := s.store.GlobalSearch(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, err = s.store.FilterSearchForAccess(r.Context(), resp, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListLicenses(w http.ResponseWriter, r *http.Request) {
	resp, err := s.store.GetLicenseSummary(r.Context(), r.URL.Query().Get("risk"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, err = s.store.FilterLicensesForAccess(r.Context(), resp, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleScorecards(w http.ResponseWriter, r *http.Request) {
	resp, err := s.store.GetScorecards(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp = FilterScorecardsForAccess(resp, s.accessContext(r))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleEvaluatePolicies(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	resp, err := s.store.EvaluatePolicies(r.Context(), s.policyRules, s.policySource, q.Get("app_id"), q.Get("fail_on"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp = FilterPoliciesForAccess(resp, s.accessContext(r))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleEvaluateCandidateSnapshot(w http.ResponseWriter, r *http.Request) {
	certCN, certOK := verifiedClientCertIdentity(r)
	if s.requireAgentMTLS && !certOK {
		writeError(w, http.StatusUnauthorized, "valid mTLS client certificate required for CI policy evaluation")
		return
	}
	// Require authentication whenever ANY auth mechanism (APIKey, ReadAPIKey, or SSO) is configured.
	authConfigured := s.apiKey != "" || s.readAPIKey != "" || s.auth.Enabled()
	if authConfigured {
		authHdr := r.Header.Get("Authorization")
		authed := (s.apiKey != "" && validBearerToken(authHdr, s.apiKey)) ||
			(s.readAPIKey != "" && validBearerToken(authHdr, s.readAPIKey)) ||
			(s.auth.Enabled() && s.auth.CurrentUser(r) != nil)
		if !authed {
			writeError(w, http.StatusUnauthorized, "authentication required for CI policy evaluation")
			return
		}
	}
	// Enforce bounded concurrency just like snapshot ingestion to prevent memory/CPU DoS.
	select {
	case s.ingestSem <- struct{}{}:
		defer func() { <-s.ingestSem }()
	default:
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusTooManyRequests, "server busy evaluating snapshots; retry shortly")
		return
	}
	var snap model.Snapshot
	if err := json.NewDecoder(io.LimitReader(r.Body, maxDecompressedPayloadBytes)).Decode(&snap); err != nil {
		writeError(w, http.StatusBadRequest, "invalid candidate snapshot JSON: "+err.Error())
		return
	}
	if err := validateSnapshotBounds(&snap); err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	rep, err := s.store.EvaluateCandidateSnapshot(r.Context(), s.policyRules, s.policySource, &snap, r.URL.Query().Get("fail_on"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "policy.ci_gate_evaluated",
		Actor:    firstNonEmpty(certCN, s.requestActor(r)),
		Role:     "ci-gate",
		SourceIP: requestSourceIP(r),
		Target:   snap.App.Name,
		Status:   strings.ToLower(rep.OverallStatus),
		Details:  map[string]any{"violations": rep.TotalViolations, "fail_on": rep.FailOnThreshold},
	})
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	resp, err := s.store.GetServiceTopology(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp = FilterTopologyForAccess(resp, s.accessContext(r))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePosture(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	acc := s.accessContext(r)
	wantSev := strings.ToUpper(strings.TrimSpace(q.Get("severity")))
	if wantSev == "ALL" {
		wantSev = ""
	}
	querySev := wantSev
	if len(acc.AllowedTeams) > 0 {
		// Query all severities first so team-scoped KPI counts stay accurate when filtering by severity.
		querySev = ""
	}
	resp, err := s.store.GetPostureSummary(r.Context(), querySev, q.Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(acc.AllowedTeams) > 0 {
		filtered := make([]SecurityFindingView, 0, len(resp.Findings))
		resp.SeverityCounts = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
		resp.CheckCounts = map[string]int{}
		totalAll := 0
		for _, f := range resp.Findings {
			if acc.CanAccessTeam(f.Team) {
				sev := strings.ToUpper(f.Severity)
				resp.SeverityCounts[sev]++
				resp.CheckCounts[f.CheckID]++
				totalAll++
				if wantSev == "" || sev == wantSev {
					filtered = append(filtered, f)
				}
			}
		}
		resp.Findings = filtered
		resp.TotalFindings = totalAll
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListVEX(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if strings.EqualFold(r.URL.Query().Get("format"), "openvex") {
		doc, err := s.store.BuildOpenVEXForAccess(r.Context(), acc)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="karon-openvex.json"`)
		writeJSON(w, http.StatusOK, doc)
		return
	}
	items, err := s.store.ListVEXStatements(r.Context(), r.URL.Query().Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(acc.AllowedTeams) > 0 {
		filtered := make([]VEXStatement, 0, len(items))
		for _, it := range items {
			if it.Team != "" && acc.CanAccessTeam(it.Team) {
				filtered = append(filtered, it)
			}
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleUpsertVEX(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !acc.CanWriteVEX {
		writeError(w, http.StatusForbidden, "current RBAC role is read-only and cannot modify VEX statements")
		return
	}
	var in VEXStatement
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid VEX JSON: "+err.Error())
		return
	}
	if len(acc.AllowedTeams) > 0 {
		det, err := s.store.GetAppDetail(r.Context(), in.AppID)
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "target application not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !acc.CanAccessTeam(det.App.Team) {
			writeError(w, http.StatusForbidden, "cannot create VEX exception for an app outside your RBAC team scope")
			return
		}
	}
	// When SSO is active, always stamp the verified authenticated identity as Author (prevent author spoofing).
	if u := s.auth.CurrentUser(r); u != nil {
		in.Author = u.Email
	}
	saved, err := s.store.UpsertVEXStatement(r.Context(), in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "vex.upserted",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   saved.CVEID + "@" + saved.AppID,
		Status:   "ok",
		Details:  map[string]any{"vex_status": saved.Status, "justification": saved.Justification, "expires_at": saved.ExpiresAt},
	})
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteVEX(w http.ResponseWriter, r *http.Request) {
	acc := s.accessContext(r)
	if !acc.CanWriteVEX {
		writeError(w, http.StatusForbidden, "current RBAC role is read-only and cannot delete VEX statements")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid VEX id")
		return
	}
	if len(acc.AllowedTeams) > 0 {
		existing, err := s.store.GetVEXStatement(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "VEX statement not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !acc.CanAccessTeam(existing.Team) {
			writeError(w, http.StatusForbidden, "cannot delete VEX exception outside your RBAC team scope")
			return
		}
	}
	if err := s.store.DeleteVEXStatement(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit.Record(AuditEvent{
		Action:   "vex.deleted",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   fmt.Sprintf("vex:%d", id),
		Status:   "ok",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleBriefing(w http.ResponseWriter, r *http.Request) {
	brief, err := s.store.BuildExecutiveBriefingForAccess(r.Context(), s.policyRules, s.policySource, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="karon-executive-briefing.html"`)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(RenderExecutiveBriefingHTML(brief)))
		return
	}
	writeJSON(w, http.StatusOK, brief)
}

func (s *Server) handleSlackDigest(w http.ResponseWriter, r *http.Request) {
	digest, err := s.store.BuildSlackDigestForAccess(r.Context(), s.webhookURL != "", s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, digest)
}

func (s *Server) handleSendSlackDigest(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/slack/digest")
	if !ok {
		return
	}
	digest, err := s.store.SendSlackDigest(r.Context(), s.webhookURL)
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "slack.digest_sent",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   "slack-webhook",
		Status:   status,
		Details:  map[string]any{"sent": digest != nil && digest.Sent},
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, digest)
		return
	}
	writeJSON(w, http.StatusOK, digest)
}

func (s *Server) handleServiceNowPreview(w http.ResponseWriter, r *http.Request) {
	preview, err := s.store.BuildServiceNowPreview(r.Context(), s.serviceNow)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	preview, err = s.store.FilterServiceNowPreviewForAccess(r.Context(), preview, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *Server) handleServiceNowSync(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/servicenow/sync")
	if !ok {
		return
	}
	res, err := s.store.PushServiceNow(r.Context(), s.serviceNow)
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "servicenow.synced",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   firstNonEmpty(s.serviceNow.InstanceURL, "servicenow-preview"),
		Status:   status,
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDXSync(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/dx/sync")
	if !ok {
		return
	}
	res, err := s.store.PushDXCatalog(r.Context(), s.dx)
	status := "ok"
	if err != nil {
		status = "error"
	}
	synced := 0
	if res != nil {
		synced = res.SyncedCount
	}
	s.audit.Record(AuditEvent{
		Action:   "dx.synced",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   "dx-catalog",
		Status:   status,
		Details:  map[string]any{"synced": synced},
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTeamsDigest(w http.ResponseWriter, r *http.Request) {
	res, err := s.store.BuildTeamsDigest(r.Context(), s.teams)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSendTeamsDigest(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/teams/digest")
	if !ok {
		return
	}
	res, err := s.store.SendTeamsDigestWithClient(r.Context(), s.teams, r.URL.Query().Get("team"), nil)
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "teams.digest.sent",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   "teams-webhook",
		Status:   status,
		Details:  map[string]any{"sent": res != nil && res.Sent},
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleJiraPreview(w http.ResponseWriter, r *http.Request) {
	res, err := s.store.BuildJiraRemediationPreview(r.Context(), s.jira, r.URL.Query().Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	acc := s.accessContext(r)
	if acc.IsTeamScoped() {
		filtered := make([]JiraIssuePreview, 0, len(res.Issues))
		for _, iss := range res.Issues {
			if acc.CanAccessTeam(iss.Team) {
				filtered = append(filtered, iss)
			}
		}
		res.Issues = filtered
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleJiraSync(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/jira/sync")
	if !ok {
		return
	}
	res, err := s.store.PushJiraIssuesWithClient(r.Context(), s.jira, r.URL.Query().Get("app_id"), nil)
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "jira.synced",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   firstNonEmpty(s.jira.ProjectKey, "jira-preview"),
		Status:   status,
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePagerDutyPreview(w http.ResponseWriter, r *http.Request) {
	res, err := s.store.BuildPagerDutyPreview(r.Context(), s.pagerDuty)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	acc := s.accessContext(r)
	if acc.IsTeamScoped() {
		filtered := make([]map[string]any, 0, len(res.Events))
		for _, ev := range res.Events {
			if pm, ok := ev["payload"].(map[string]any); ok {
				if team, _ := pm["group"].(string); acc.CanAccessTeam(team) {
					filtered = append(filtered, ev)
				}
			}
		}
		res.Events = filtered
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePagerDutyTrigger(w http.ResponseWriter, r *http.Request) {
	acc, ok := s.requireAdminRole(w, r, "POST /api/v1/integrations/pagerduty/trigger")
	if !ok {
		return
	}
	res, err := s.store.TriggerPagerDutyWithClient(r.Context(), s.pagerDuty, nil)
	status := "ok"
	if err != nil {
		status = "error"
	}
	s.audit.Record(AuditEvent{
		Action:   "pagerduty.triggered",
		Actor:    s.requestActor(r),
		Role:     acc.Role,
		SourceIP: requestSourceIP(r),
		Target:   "pagerduty-events-v2",
		Status:   status,
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListRuntimes(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ListRuntimeMatrix(r.Context(), r.URL.Query().Get("runtime"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rows = FilterRuntimesForAccess(rows, s.accessContext(r))
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleListLegacyRadar(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ListLegacyRadar(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rows = FilterProcessesForAccess(rows, s.accessContext(r))
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleListChanges(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	events, err := s.store.ListChangeEvents(r.Context(), q.Get("type"), q.Get("app_id"), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	events, err = s.store.FilterChangesForAccess(r.Context(), events, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	certs, err := s.store.ListTLSCerts(r.Context(), r.URL.Query().Get("app_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	certs, err = s.store.FilterCertificatesForAccess(r.Context(), certs, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, certs)
}

func (s *Server) handleCompliance(w http.ResponseWriter, r *http.Request) {
	report, err := s.store.EvaluateComplianceForAccess(r.Context(), r.URL.Query().Get("framework"), s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleExportInventoryCSV(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="karon-inventory.csv"`)
	if err := s.store.ExportInventoryCSVForAccess(r.Context(), w, s.accessContext(r)); err != nil {
		log.Printf("[karon-server] csv export error: %v", err)
	}
}

func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.store.ListHosts(r.Context(), r.URL.Query().Get("platform"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hosts, err = s.store.FilterHostsForAccess(r.Context(), hosts, s.accessContext(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, hosts)
}

func (s *Server) handleListComponents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	comps, err := s.store.ListComponentsForAccess(r.Context(), q.Get("q"), q.Get("ecosystem"), q.Get("app_id"), limit, offset, s.accessContext(r))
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
	vulns = FilterVulnerabilitiesForAccess(vulns, s.accessContext(r))
	writeJSON(w, http.StatusOK, vulns)
}

func (s *Server) handleSyncStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.enricher.Status())
}

func (s *Server) handleSyncVulnerabilities(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdminRole(w, r, "POST /api/v1/vulnerabilities/sync"); !ok {
		return
	}
	if s.syncCooldown > 0 {
		s.syncMu.Lock()
		if !s.lastManualSync.IsZero() {
			elapsed := time.Since(s.lastManualSync)
			if elapsed < s.syncCooldown {
				waitSec := int(math.Ceil((s.syncCooldown - elapsed).Seconds()))
				s.syncMu.Unlock()
				w.Header().Set("Retry-After", strconv.Itoa(waitSec))
				writeError(w, http.StatusTooManyRequests, fmt.Sprintf("CVE sync rate-limited; retry after %ds", waitSec))
				return
			}
		}
		s.lastManualSync = time.Now().UTC()
		s.syncMu.Unlock()
	}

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
	if s.webDir == "" || s.absWebDir == "" {
		writeJSON(w, http.StatusOK, map[string]string{
			"service": "karon-server",
			"message": "API is running. Start the web UI dev server or pass --web-dir=web/dist.",
		})
		return
	}

	// Reject explicit path traversal segments before joining with absWebDir
	rawPath := r.URL.Path
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			writeError(w, http.StatusBadRequest, "invalid path")
			return
		}
	}

	cleaned := filepath.Clean(strings.TrimPrefix(rawPath, "/"))
	target := filepath.Join(s.absWebDir, cleaned)
	absTarget, err := filepath.Abs(target)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid path")
		return
	}
	rel, err := filepath.Rel(s.absWebDir, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		writeError(w, http.StatusBadRequest, "invalid path")
		return
	}

	if info, err := os.Stat(absTarget); err == nil && !info.IsDir() {
		if strings.HasPrefix(rel, "assets"+string(filepath.Separator)) {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else if rel == "index.html" {
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		}
		http.ServeFile(w, r, absTarget)
		return
	}

	indexPath := filepath.Join(s.absWebDir, "index.html")
	if _, err := os.Stat(indexPath); err == nil {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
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
