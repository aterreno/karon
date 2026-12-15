package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	sessionCookieName = "karon_session"
	stateCookieName   = "karon_oauth_state"
	sessionDuration   = 24 * time.Hour
)

// GoogleAuthConfig enables optional Google OAuth2/OIDC SSO while preserving zero-login demo mode when unset.
type GoogleAuthConfig struct {
	ClientID       string
	ClientSecret   string
	RedirectURL    string   // Optional explicit callback URL; auto-derived from request Host if empty
	AllowedDomains []string // Optional email domain allow-list (e.g. ["example.org"])
	SessionSecret  string   // HMAC signing key (auto-generated random 32B if empty)
	DemoMode       bool     // Informational flag for UI banner
}

// SessionUser represents an authenticated Google SSO operator.
type SessionUser struct {
	Email   string `json:"email"`
	Name    string `json:"name"`
	Picture string `json:"picture,omitempty"`
	Domain  string `json:"domain,omitempty"`
	Exp     int64  `json:"exp"`
}

// AuthStatus is returned by GET /api/v1/auth/me so the SPA knows whether Google SSO is required and what RBAC scope applies.
type AuthStatus struct {
	SSOEnabled     bool         `json:"sso_enabled"`
	Provider       string       `json:"provider,omitempty"`
	DemoMode       bool         `json:"demo_mode"`
	Authenticated  bool         `json:"authenticated"`
	User           *SessionUser `json:"user,omitempty"`
	LoginURL       string       `json:"login_url,omitempty"`
	Role           string       `json:"role,omitempty"`
	AllowedTeams   []string     `json:"allowed_teams,omitempty"`
	CanWriteVEX    bool         `json:"can_write_vex"`
	RBACEnabled    bool         `json:"rbac_enabled"`
	IsDemoOverride bool         `json:"is_demo_override,omitempty"`
}

// AuthManager implements stateless HMAC-signed session cookies + Google OAuth2/OIDC authorization code flow.
type AuthManager struct {
	cfg           GoogleAuthConfig
	secret        []byte
	httpClient    *http.Client
	authURL       string
	tokenURL      string
	userInfoURL   string
	allowedDomain map[string]bool
}

func NewAuthManager(cfg GoogleAuthConfig) *AuthManager {
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.ClientSecret = strings.TrimSpace(cfg.ClientSecret)
	cfg.RedirectURL = strings.TrimSpace(cfg.RedirectURL)

	var secret []byte
	if strings.TrimSpace(cfg.SessionSecret) != "" {
		secret = []byte(cfg.SessionSecret)
	} else {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}

	allowed := make(map[string]bool)
	for _, d := range cfg.AllowedDomains {
		clean := strings.ToLower(strings.TrimSpace(d))
		if clean != "" {
			allowed[clean] = true
		}
	}

	return &AuthManager{
		cfg:           cfg,
		secret:        secret,
		httpClient:    &http.Client{Timeout: 10 * time.Second},
		authURL:       "https://accounts.google.com/o/oauth2/v2/auth",
		tokenURL:      "https://oauth2.googleapis.com/token",
		userInfoURL:   "https://openidconnect.googleapis.com/v1/userinfo",
		allowedDomain: allowed,
	}
}

// Enabled reports whether Google SSO login is active. When false, Karon runs in open / demo mode.
func (a *AuthManager) Enabled() bool {
	return a != nil && a.cfg.ClientID != "" && a.cfg.ClientSecret != ""
}

// Status builds the AuthStatus for the current HTTP request.
func (a *AuthManager) Status(r *http.Request) AuthStatus {
	if !a.Enabled() {
		return AuthStatus{
			SSOEnabled:    false,
			DemoMode:      a != nil && a.cfg.DemoMode,
			Authenticated: true,
		}
	}
	user := a.CurrentUser(r)
	return AuthStatus{
		SSOEnabled:    true,
		Provider:      "google",
		DemoMode:      a.cfg.DemoMode,
		Authenticated: user != nil,
		User:          user,
		LoginURL:      "/auth/google/login",
	}
}

// CurrentUser verifies the HMAC-signed session cookie and returns the active user (or nil).
func (a *AuthManager) CurrentUser(r *http.Request) *SessionUser {
	if a == nil {
		return nil
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	return a.verifySessionToken(c.Value)
}

func (a *AuthManager) signSessionToken(u SessionUser) string {
	payload, _ := json.Marshal(u)
	enc := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return enc + "." + sig
}

func (a *AuthManager) verifySessionToken(tok string) *SessionUser {
	parts := strings.SplitN(tok, ".", 2)
	if len(parts) != 2 {
		return nil
	}
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(parts[0]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[1]), []byte(expectedSig)) {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil
	}
	var u SessionUser
	if json.Unmarshal(raw, &u) != nil || u.Email == "" {
		return nil
	}
	if time.Now().UTC().Unix() > u.Exp {
		return nil
	}
	return &u
}

func (a *AuthManager) resolveRedirectURL(r *http.Request) string {
	if a.cfg.RedirectURL != "" {
		return a.cfg.RedirectURL
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s/auth/google/callback", scheme, r.Host)
}

func isSecureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// HandleGoogleLogin redirects the browser to Google's OAuth2 consent screen with a CSRF state cookie.
func (a *AuthManager) HandleGoogleLogin(w http.ResponseWriter, r *http.Request) {
	if !a.Enabled() {
		http.Redirect(w, r, "/app", http.StatusFound)
		return
	}
	stateBytes := make([]byte, 16)
	_, _ = rand.Read(stateBytes)
	state := hex.EncodeToString(stateBytes)

	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    state,
		Path:     "/",
		MaxAge:   300,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
	})

	q := url.Values{}
	q.Set("client_id", a.cfg.ClientID)
	q.Set("redirect_uri", a.resolveRedirectURL(r))
	q.Set("response_type", "code")
	q.Set("scope", "openid email profile")
	q.Set("state", state)
	q.Set("prompt", "select_account")
	if len(a.cfg.AllowedDomains) == 1 && strings.TrimSpace(a.cfg.AllowedDomains[0]) != "" {
		q.Set("hd", strings.TrimSpace(a.cfg.AllowedDomains[0]))
	}

	http.Redirect(w, r, a.authURL+"?"+q.Encode(), http.StatusFound)
}

// HandleGoogleCallback validates CSRF state, exchanges the authorization code, verifies domain allow-list,
// and mints a signed HttpOnly session cookie.
func (a *AuthManager) HandleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if !a.Enabled() {
		http.Redirect(w, r, "/app", http.StatusFound)
		return
	}
	stateCookie, err := r.Cookie(stateCookieName)
	if err != nil || stateCookie.Value == "" || stateCookie.Value != r.URL.Query().Get("state") {
		writeError(w, http.StatusBadRequest, "invalid oauth state")
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		writeError(w, http.StatusBadRequest, "missing authorization code")
		return
	}

	// Clear one-time state cookie
	http.SetCookie(w, &http.Cookie{Name: stateCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})

	// 1. Exchange authorization code for access token
	form := url.Values{}
	form.Set("code", code)
	form.Set("client_id", a.cfg.ClientID)
	form.Set("client_secret", a.cfg.ClientSecret)
	form.Set("redirect_uri", a.resolveRedirectURL(r))
	form.Set("grant_type", "authorization_code")

	tokReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, a.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "oauth request build failed")
		return
	}
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokResp, err := a.httpClient.Do(tokReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, "google token exchange failed")
		return
	}
	defer tokResp.Body.Close()
	if tokResp.StatusCode >= 300 {
		writeError(w, http.StatusUnauthorized, "google token exchange rejected")
		return
	}
	var tokBody struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(tokResp.Body, 1<<20)).Decode(&tokBody); err != nil || tokBody.AccessToken == "" {
		writeError(w, http.StatusUnauthorized, "invalid google token payload")
		return
	}

	// 2. Fetch verified Google OIDC userinfo
	uiReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, a.userInfoURL, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "userinfo request build failed")
		return
	}
	uiReq.Header.Set("Authorization", "Bearer "+tokBody.AccessToken)
	uiResp, err := a.httpClient.Do(uiReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, "google userinfo fetch failed")
		return
	}
	defer uiResp.Body.Close()
	if uiResp.StatusCode >= 300 {
		writeError(w, http.StatusUnauthorized, "google userinfo rejected")
		return
	}
	var profile struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
		Picture       string `json:"picture"`
		HD            string `json:"hd"`
	}
	if err := json.NewDecoder(io.LimitReader(uiResp.Body, 1<<20)).Decode(&profile); err != nil || profile.Email == "" {
		writeError(w, http.StatusUnauthorized, "incomplete google user profile")
		return
	}

	domain := strings.ToLower(profile.HD)
	if domain == "" {
		if _, dom, ok := strings.Cut(profile.Email, "@"); ok {
			domain = strings.ToLower(dom)
		}
	}
	if len(a.allowedDomain) > 0 && !a.allowedDomain[domain] {
		writeError(w, http.StatusForbidden, "email domain not authorized for this Karon instance")
		return
	}

	user := SessionUser{
		Email:   profile.Email,
		Name:    firstNonEmpty(profile.Name, profile.Email),
		Picture: profile.Picture,
		Domain:  domain,
		Exp:     time.Now().UTC().Add(sessionDuration).Unix(),
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    a.signSessionToken(user),
		Path:     "/",
		MaxAge:   int(sessionDuration.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
	})
	http.Redirect(w, r, "/app", http.StatusFound)
}

// HandleLogout clears the signed session cookie.
func (a *AuthManager) HandleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}
