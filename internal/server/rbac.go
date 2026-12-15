package server

import (
	"net/http"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// RBACRule maps a Google SSO email or domain to a Karon role and optional team scope.
type RBACRule struct {
	Email  string   `yaml:"email,omitempty" json:"email,omitempty"`
	Domain string   `yaml:"domain,omitempty" json:"domain,omitempty"`
	Role   string   `yaml:"role" json:"role"` // admin, security_auditor, team_member
	Teams  []string `yaml:"teams,omitempty" json:"teams,omitempty"`
}

// RBACConfig defines declarative role-based access rules loaded from KARON_RBAC_FILE.
type RBACConfig struct {
	DefaultRole string     `yaml:"default_role" json:"default_role"`
	Rules       []RBACRule `yaml:"rules" json:"rules"`
}

// AccessContext describes the effective role and team permissions for an HTTP request.
type AccessContext struct {
	Role           string   `json:"role"`            // admin, security_auditor, team_member
	AllowedTeams   []string `json:"allowed_teams"`   // empty means all teams allowed
	CanAdmin       bool     `json:"can_admin"`       // true only for admin role (CVE sync, Slack/ServiceNow/DX push)
	CanWriteVEX    bool     `json:"can_write_vex"`   // true for admin & team_member (for their teams)
	RBACEnabled    bool     `json:"rbac_enabled"`    // true when YAML RBAC rules are loaded
	IsDemoOverride bool     `json:"is_demo_override"` // true when previewing role via X-Karon-Demo-Role in demo mode
}

// IsTeamScoped reports whether this caller is restricted to a subset of teams.
func (a AccessContext) IsTeamScoped() bool {
	return len(a.AllowedTeams) > 0
}

// CanAccessTeam reports whether the caller may inspect resources owned by team.
func (a AccessContext) CanAccessTeam(team string) bool {
	if len(a.AllowedTeams) == 0 {
		return true
	}
	t := strings.ToLower(strings.TrimSpace(team))
	for _, allowed := range a.AllowedTeams {
		if strings.ToLower(strings.TrimSpace(allowed)) == t {
			return true
		}
	}
	return false
}

// RBACEngine resolves caller roles from verified SSO users (production) or demo preview headers (demo mode).
type RBACEngine struct {
	enabled bool
	cfg     RBACConfig
}

// LoadRBACStrict loads YAML RBAC rules from path and returns an error if an explicit path cannot be read or parsed.
func LoadRBACStrict(path string) (*RBACEngine, error) {
	e := &RBACEngine{cfg: RBACConfig{DefaultRole: "security_auditor"}}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return e, nil
	}
	data, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, err
	}
	var cfg RBACConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.DefaultRole == "" {
		cfg.DefaultRole = "security_auditor"
	}
	e.cfg = cfg
	e.enabled = true
	return e, nil
}

// LoadRBAC loads optional YAML RBAC rules from path.
func LoadRBAC(path string) *RBACEngine {
	e, err := LoadRBACStrict(path)
	if err != nil {
		return &RBACEngine{cfg: RBACConfig{DefaultRole: "security_auditor"}}
	}
	return e
}

// Resolve computes the effective AccessContext for an incoming request.
func (e *RBACEngine) Resolve(r *http.Request, user *SessionUser, ssoEnabled bool) AccessContext {
	// Production SSO mode: never allow demo override headers; match strictly against verified SSO user.
	if ssoEnabled {
		if user == nil {
			return AccessContext{Role: "anonymous", CanAdmin: false, CanWriteVEX: false, RBACEnabled: e != nil && e.enabled}
		}
		if e == nil || !e.enabled {
			return AccessContext{Role: "admin", CanAdmin: true, CanWriteVEX: true, RBACEnabled: false}
		}
		email := strings.ToLower(strings.TrimSpace(user.Email))
		dom := strings.ToLower(strings.TrimSpace(user.Domain))
		for _, rule := range e.cfg.Rules {
			if rule.Email != "" && strings.EqualFold(rule.Email, email) {
				return buildAccessContext(rule.Role, rule.Teams, true, false)
			}
		}
		for _, rule := range e.cfg.Rules {
			if rule.Domain != "" && strings.EqualFold(rule.Domain, dom) {
				return buildAccessContext(rule.Role, rule.Teams, true, false)
			}
		}
		return buildAccessContext(e.cfg.DefaultRole, nil, true, false)
	}

	// Demo / Open mode: allow safe interactive role preview via X-Karon-Demo-Role header or ?demo_role= query param
	rawPreview := strings.TrimSpace(r.Header.Get("X-Karon-Demo-Role"))
	if rawPreview == "" {
		rawPreview = strings.TrimSpace(r.URL.Query().Get("demo_role"))
	}
	if rawPreview != "" && !strings.EqualFold(rawPreview, "admin") {
		if strings.EqualFold(rawPreview, "security_auditor") {
			return buildAccessContext("security_auditor", nil, true, true)
		}
		if strings.HasPrefix(strings.ToLower(rawPreview), "team:") {
			teamName := strings.TrimSpace(rawPreview[5:])
			if teamName != "" {
				return buildAccessContext("team_member", []string{teamName}, true, true)
			}
		}
	}

	return AccessContext{
		Role:        "admin",
		CanAdmin:    true,
		CanWriteVEX: true,
		RBACEnabled: e != nil && e.enabled,
	}
}

func buildAccessContext(role string, teams []string, enabled, demoOverride bool) AccessContext {
	r := strings.ToLower(strings.TrimSpace(role))
	switch r {
	case "admin":
		return AccessContext{Role: "admin", CanAdmin: true, CanWriteVEX: true, RBACEnabled: enabled, IsDemoOverride: demoOverride}
	case "team_member":
		return AccessContext{Role: "team_member", AllowedTeams: teams, CanAdmin: false, CanWriteVEX: true, RBACEnabled: enabled, IsDemoOverride: demoOverride}
	default:
		return AccessContext{Role: "security_auditor", AllowedTeams: teams, CanAdmin: false, CanWriteVEX: false, RBACEnabled: enabled, IsDemoOverride: demoOverride}
	}
}
