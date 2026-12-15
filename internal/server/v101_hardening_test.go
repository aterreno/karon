package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestServiceNowIdempotentUpsertAndDXSync(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	// Mock ServiceNow Table API supporting GET correlation_id lookup + POST create + PATCH update
	var mu sync.Mutex
	records := map[string]string{} // table|correlation_id -> sys_id
	postCount := 0
	patchCount := 0
	dxCount := 0

	mockHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/now/table/"):
			table := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/now/table/"), "/")[0]
			q := r.URL.Query().Get("sysparm_query")
			corr := strings.TrimPrefix(q, "correlation_id=")
			if sid, ok := records[table+"|"+corr]; ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"result": []map[string]string{{"sys_id": sid}}})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"result": []any{}})
			}
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/now/table/"):
			table := strings.TrimPrefix(r.URL.Path, "/api/now/table/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			postCount++
			sid := "sys-" + table + "-" + string(rune('a'+(postCount%26)))
			if corr, _ := body["correlation_id"].(string); corr != "" {
				records[table+"|"+corr] = sid
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]string{"sys_id": sid}})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/now/table/"):
			patchCount++
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]string{"status": "updated"}})
		case r.Method == http.MethodPost && r.URL.Path == "/dx/entities.upsert":
			if r.Header.Get("Authorization") != "Bearer dx-secret-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			dxCount++
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.NotFound(w, r)
		}
	})

	// Test PushServiceNow idempotency using custom RoundTripper on default transport via httptest isn't possible without replacing http.DefaultTransport;
	// instead swap http.DefaultTransport temporarily (test is not t.Parallel)
	origTransport := http.DefaultTransport
	http.DefaultTransport = rtFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		mockHandler.ServeHTTP(rec, req)
		return rec.Result(), nil
	})
	defer func() { http.DefaultTransport = origTransport }()

	snowCfg := ServiceNowConfig{
		InstanceURL: "https://mock.service-now.example",
		Username:    "svc_karon",
		Password:    "secret",
	}

	// 1st sync: all records created via POST
	res1, err := store.PushServiceNow(ctx, snowCfg)
	if err != nil {
		t.Fatalf("1st PushServiceNow: %v", err)
	}
	if res1.CreatedCount == 0 || res1.UpdatedCount != 0 {
		t.Fatalf("expected 1st sync created>0 updated=0, got created=%d updated=%d", res1.CreatedCount, res1.UpdatedCount)
	}

	// 2nd sync: 100% idempotent PATCH updates, ZERO duplicate POSTs!
	res2, err := store.PushServiceNow(ctx, snowCfg)
	if err != nil {
		t.Fatalf("2nd PushServiceNow: %v", err)
	}
	if res2.CreatedCount != 0 || res2.UpdatedCount != res1.CreatedCount {
		t.Fatalf("expected 2nd sync created=0 updated=%d, got created=%d updated=%d", res1.CreatedCount, res2.CreatedCount, res2.UpdatedCount)
	}

	// Test native DX push via HTTP handler POST /api/v1/integrations/dx/sync
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		DX: DXConfig{BaseURL: "https://mock.dx.example/dx", APIToken: "dx-secret-token"},
	})
	defer srv.Close()

	dxRec := httptest.NewRecorder()
	srv.ServeHTTP(dxRec, httptest.NewRequest(http.MethodPost, "/api/v1/integrations/dx/sync", nil))
	if dxRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/integrations/dx/sync status=%d body=%s", dxRec.Code, dxRec.Body.String())
	}
	var dxResp DXSyncResponse
	if err := json.Unmarshal(dxRec.Body.Bytes(), &dxResp); err != nil {
		t.Fatalf("decode DX response: %v", err)
	}
	if !dxResp.LiveConnected || dxResp.SyncedCount == 0 || dxCount != dxResp.SyncedCount {
		t.Fatalf("unexpected DX sync result: resp=%+v dxCount=%d", dxResp, dxCount)
	}
}

func TestCSRFDefenseAndRateLimitingAndAllMCPTools(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	auth := NewAuthManager(GoogleAuthConfig{
		ClientID:      "cid",
		ClientSecret:  "csec",
		SessionSecret: "csrf-test-secret",
	})
	sessionTok := auth.signSessionToken(SessionUser{
		Email: "admin@example.org",
		Name:  "Admin",
		Exp:   time.Now().Add(time.Hour).Unix(),
	})

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Auth:       auth,
		ReadAPIKey: "read-secret",
	})
	defer srv.Close()

	// 1. Cross-site cookie-authenticated mutation MUST be blocked with 403
	crossReq := httptest.NewRequest(http.MethodPost, "https://karon.internal/api/v1/integrations/dx/sync", nil)
	crossReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionTok})
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossRec := httptest.NewRecorder()
	srv.ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site Sec-Fetch-Site cookie mutation, got %d", crossRec.Code)
	}

	// 2. Mismatched Origin on cookie-authenticated mutation MUST be blocked with 403
	badOriginReq := httptest.NewRequest(http.MethodPost, "https://karon.internal/api/v1/integrations/dx/sync", nil)
	badOriginReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionTok})
	badOriginReq.Header.Set("Origin", "https://evil.attacker.example")
	badOriginRec := httptest.NewRecorder()
	srv.ServeHTTP(badOriginRec, badOriginReq)
	if badOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched Origin cookie mutation, got %d", badOriginRec.Code)
	}

	// 3. Same-origin cookie mutation MUST pass CSRF guard
	okReq := httptest.NewRequest(http.MethodPost, "https://karon.internal/api/v1/integrations/dx/sync", nil)
	okReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionTok})
	okReq.Header.Set("Origin", "https://karon.internal")
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	okRec := httptest.NewRecorder()
	srv.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on same-origin cookie mutation, got %d: %s", okRec.Code, okRec.Body.String())
	}

	// 4. Per-IP token bucket rate limiter returns 429 once burst exhausted
	lim := newIPRateLimiter(1, 2)
	if !lim.Allow("10.0.0.1") || !lim.Allow("10.0.0.1") {
		t.Fatal("expected initial burst of 2 to pass")
	}
	if lim.Allow("10.0.0.1") {
		t.Fatal("expected 3rd immediate request to be rate-limited")
	}

	// 5. Exercise ALL 7 MCP tools + resources/list + resources/read + unknown method
	mcpCalls := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"karon://overview"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"karon://attack-paths"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"karon://renovate-preset"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"karon_overview","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"karon_get_attack_paths","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"karon_list_policy_violations","arguments":{"fail_on":"high"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"karon_get_team_scorecards","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"karon_get_app_context","arguments":{"app_id":"order-fulfilment-api::prod"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"karon_get_fix_kit","arguments":{"app_id":"order-fulfilment-api::prod"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"unknown/method"}`,
	}
	for _, payload := range mcpCalls {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", bytes.NewBufferString(payload))
		req.Header.Set("Authorization", "Bearer read-secret")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("MCP %s returned HTTP %d: %s", payload, rec.Code, rec.Body.String())
		}
	}

	// 6. TLS helper coverage (MTLSEnabled + SAN fallbacks)
	if (ServerTLSConfig{CertFile: "a", KeyFile: "b", ClientCAFile: "ca"}).MTLSEnabled() != true {
		t.Fatal("expected MTLSEnabled=true")
	}
	uri, _ := url.Parse("spiffe://cluster.local/ns/karon/sa/agent")
	rSAN := httptest.NewRequest(http.MethodGet, "/", nil)
	rSAN.TLS = &tls.ConnectionState{
		VerifiedChains:   [][]*x509.Certificate{{{}}},
		PeerCertificates: []*x509.Certificate{{DNSNames: []string{"agent-dns.internal"}, NotAfter: time.Now().Add(time.Hour)}},
	}
	if id, _, ok := verifiedClientCertInfo(rSAN); !ok || id != "agent-dns.internal" {
		t.Fatalf("expected DNS SAN fallback, got ok=%v id=%q", ok, id)
	}
	rURI := httptest.NewRequest(http.MethodGet, "/", nil)
	rURI.TLS = &tls.ConnectionState{
		VerifiedChains:   [][]*x509.Certificate{{{}}},
		PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{uri}, NotAfter: time.Now().Add(time.Hour)}},
	}
	if id, _, ok := verifiedClientCertInfo(rURI); !ok || id != uri.String() {
		t.Fatalf("expected URI SAN fallback, got ok=%v id=%q", ok, id)
	}
}
