package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	scimSchemaUser    = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimSchemaGroup   = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimSchemaList    = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimSchemaPatchOp = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

// SCIMUser models an RFC 7643 SCIM 2.0 User synced from Microsoft Entra ID, Okta, or Google Workspace.
type SCIMUser struct {
	Schemas     []string     `json:"schemas"`
	ID          string       `json:"id"`
	ExternalID  string       `json:"externalId,omitempty"`
	UserName    string       `json:"userName"`
	DisplayName string       `json:"displayName,omitempty"`
	Active      bool         `json:"active"`
	Emails      []SCIMEmail  `json:"emails,omitempty"`
	Meta        SCIMResource `json:"meta"`
}

type SCIMEmail struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary,omitempty"`
}

type SCIMResource struct {
	ResourceType string `json:"resourceType"`
	LastModified string `json:"lastModified,omitempty"`
}

// SCIMGroup models an RFC 7643 SCIM 2.0 Group mapped dynamically to Karon RBAC roles & team scopes.
type SCIMGroup struct {
	Schemas     []string          `json:"schemas"`
	ID          string            `json:"id"`
	DisplayName string            `json:"displayName"`
	Members     []SCIMGroupMember `json:"members,omitempty"`
	KaronRole   string            `json:"karonRole,omitempty"`
	KaronTeam   string            `json:"karonTeam,omitempty"`
	Meta        SCIMResource      `json:"meta"`
}

type SCIMGroupMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

func newSCIMID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

// InferKaronRoleFromGroupName maps standard corporate IdP group names (Entra ID / Okta / Google)
// to Karon RBAC roles & team slugs automatically:
//   - "karon-admin", "karon-admins", "karon:admin" -> role="admin"
//   - "karon-auditor", "karon-security-auditor", "karon:security_auditor" -> role="security_auditor"
//   - "karon-team-<slug>", "team:<slug>", "karon:team:<slug>" -> role="team_member", team="<slug>"
func InferKaronRoleFromGroupName(displayName string) (role string, team string) {
	low := strings.ToLower(strings.TrimSpace(displayName))
	switch {
	case low == "karon-admin" || low == "karon-admins" || low == "karon:admin" || strings.HasSuffix(low, "-karon-admin"):
		return "admin", ""
	case strings.HasPrefix(low, "karon-team-"):
		return "team_member", strings.TrimPrefix(low, "karon-team-")
	case strings.HasPrefix(low, "karon:team:"):
		return "team_member", strings.TrimPrefix(low, "karon:team:")
	case strings.HasPrefix(low, "team:"):
		return "team_member", strings.TrimPrefix(low, "team:")
	default:
		return "security_auditor", ""
	}
}

// UpsertSCIMUser creates or updates a SCIM 2.0 user record (including instant active=false deprovisioning).
func (s *Store) UpsertSCIMUser(ctx context.Context, u SCIMUser) (*SCIMUser, error) {
	userName := strings.ToLower(strings.TrimSpace(u.UserName))
	if userName == "" {
		return nil, fmt.Errorf("userName is required")
	}
	email := userName
	for _, em := range u.Emails {
		if strings.TrimSpace(em.Value) != "" {
			email = strings.ToLower(strings.TrimSpace(em.Value))
			if em.Primary {
				break
			}
		}
	}
	id := strings.TrimSpace(u.ID)
	if id == "" {
		// Preserve existing ID if userName already exists
		_ = s.queryRow(ctx, `SELECT id FROM scim_users WHERE user_name = ?`, userName).Scan(&id)
		if id == "" {
			id = newSCIMID("usr")
		}
	}
	activeInt := 0
	if u.Active {
		activeInt = 1
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, err := s.exec(ctx, `
		INSERT INTO scim_users (id, user_name, email, display_name, active, external_id, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			user_name=excluded.user_name, email=excluded.email, display_name=excluded.display_name,
			active=excluded.active, external_id=excluded.external_id, updated_at=excluded.updated_at
	`, id, userName, email, strings.TrimSpace(u.DisplayName), activeInt, strings.TrimSpace(u.ExternalID), nowStr)
	if err != nil {
		return nil, err
	}
	return s.GetSCIMUser(ctx, id)
}

func (s *Store) GetSCIMUser(ctx context.Context, id string) (*SCIMUser, error) {
	var u SCIMUser
	var email, updatedAt string
	var activeInt int
	if err := s.queryRow(ctx, `
		SELECT id, user_name, email, display_name, active, external_id, updated_at
		FROM scim_users WHERE id = ?
	`, id).Scan(&u.ID, &u.UserName, &email, &u.DisplayName, &activeInt, &u.ExternalID, &updatedAt); err != nil {
		return nil, err
	}
	u.Schemas = []string{scimSchemaUser}
	u.Active = activeInt != 0
	if email != "" {
		u.Emails = []SCIMEmail{{Value: email, Primary: true}}
	}
	u.Meta = SCIMResource{ResourceType: "User", LastModified: updatedAt}
	return &u, nil
}

func (s *Store) ListSCIMUsers(ctx context.Context) ([]SCIMUser, error) {
	rows, err := s.query(ctx, `SELECT id, user_name, email, display_name, active, external_id, updated_at FROM scim_users ORDER BY user_name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SCIMUser, 0)
	for rows.Next() {
		var u SCIMUser
		var email, updatedAt string
		var activeInt int
		if rows.Scan(&u.ID, &u.UserName, &email, &u.DisplayName, &activeInt, &u.ExternalID, &updatedAt) != nil {
			continue
		}
		u.Schemas = []string{scimSchemaUser}
		u.Active = activeInt != 0
		if email != "" {
			u.Emails = []SCIMEmail{{Value: email, Primary: true}}
		}
		u.Meta = SCIMResource{ResourceType: "User", LastModified: updatedAt}
		out = append(out, u)
	}
	return out, nil
}

func (s *Store) SetSCIMUserActive(ctx context.Context, id string, active bool) (*SCIMUser, error) {
	activeInt := 0
	if active {
		activeInt = 1
	}
	_, err := s.exec(ctx, `UPDATE scim_users SET active = ?, updated_at = ? WHERE id = ?`, activeInt, time.Now().UTC().Format(time.RFC3339), id)
	if err != nil {
		return nil, err
	}
	return s.GetSCIMUser(ctx, id)
}

func (s *Store) DeleteSCIMUser(ctx context.Context, id string) error {
	_, _ = s.exec(ctx, `DELETE FROM scim_group_members WHERE user_id = ?`, id)
	_, err := s.exec(ctx, `DELETE FROM scim_users WHERE id = ?`, id)
	return err
}

// UpsertSCIMGroup creates or updates a SCIM 2.0 Group + membership table with dynamic Karon RBAC role mapping.
func (s *Store) UpsertSCIMGroup(ctx context.Context, g SCIMGroup) (*SCIMGroup, error) {
	dn := strings.TrimSpace(g.DisplayName)
	if dn == "" {
		return nil, fmt.Errorf("displayName is required")
	}
	id := strings.TrimSpace(g.ID)
	if id == "" {
		_ = s.queryRow(ctx, `SELECT id FROM scim_groups WHERE display_name = ?`, dn).Scan(&id)
		if id == "" {
			id = newSCIMID("grp")
		}
	}
	role := strings.TrimSpace(g.KaronRole)
	team := strings.TrimSpace(g.KaronTeam)
	if role == "" {
		role, team = InferKaronRoleFromGroupName(dn)
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, err := s.exec(ctx, `
		INSERT INTO scim_groups (id, display_name, karon_role, karon_team, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			display_name=excluded.display_name, karon_role=excluded.karon_role,
			karon_team=excluded.karon_team, updated_at=excluded.updated_at
	`, id, dn, role, team, nowStr)
	if err != nil {
		return nil, err
	}
	if g.Members != nil {
		_, _ = s.exec(ctx, `DELETE FROM scim_group_members WHERE group_id = ?`, id)
		for _, m := range g.Members {
			if uid := strings.TrimSpace(m.Value); uid != "" {
				_, _ = s.exec(ctx, `INSERT INTO scim_group_members (group_id, user_id) VALUES (?, ?) ON CONFLICT DO NOTHING`, id, uid)
			}
		}
	}
	return s.GetSCIMGroup(ctx, id)
}

func (s *Store) GetSCIMGroup(ctx context.Context, id string) (*SCIMGroup, error) {
	var g SCIMGroup
	var updatedAt string
	if err := s.queryRow(ctx, `SELECT id, display_name, karon_role, karon_team, updated_at FROM scim_groups WHERE id = ?`, id).
		Scan(&g.ID, &g.DisplayName, &g.KaronRole, &g.KaronTeam, &updatedAt); err != nil {
		return nil, err
	}
	g.Schemas = []string{scimSchemaGroup}
	g.Meta = SCIMResource{ResourceType: "Group", LastModified: updatedAt}
	if rows, err := s.query(ctx, `SELECT user_id FROM scim_group_members WHERE group_id = ? ORDER BY user_id ASC`, id); err == nil {
		for rows.Next() {
			var uid string
			if rows.Scan(&uid) == nil {
				g.Members = append(g.Members, SCIMGroupMember{Value: uid})
			}
		}
		rows.Close()
	}
	return &g, nil
}

func (s *Store) ListSCIMGroups(ctx context.Context) ([]SCIMGroup, error) {
	rows, err := s.query(ctx, `SELECT id FROM scim_groups ORDER BY display_name ASC`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	out := make([]SCIMGroup, 0, len(ids))
	for _, id := range ids {
		if g, err := s.GetSCIMGroup(ctx, id); err == nil {
			out = append(out, *g)
		}
	}
	return out, nil
}

func (s *Store) DeleteSCIMGroup(ctx context.Context, id string) error {
	_, _ = s.exec(ctx, `DELETE FROM scim_group_members WHERE group_id = ?`, id)
	_, err := s.exec(ctx, `DELETE FROM scim_groups WHERE id = ?`, id)
	return err
}

// ResolveSCIMAccess computes dynamic RBAC permissions for an authenticated SSO email from SCIM-provisioned
// users & group memberships. Returns (ctx, found, revoked):
//   - revoked=true means the user was explicitly deprovisioned (active=false) via SCIM and MUST be denied immediately!
//   - found=true means SCIM groups dynamically resolved the user's Karon role & allowed teams.
func (s *Store) ResolveSCIMAccess(ctx context.Context, email string) (acc AccessContext, found bool, revoked bool) {
	clean := strings.ToLower(strings.TrimSpace(email))
	if clean == "" {
		return AccessContext{}, false, false
	}
	var uid string
	var activeInt int
	if err := s.queryRow(ctx, `SELECT id, active FROM scim_users WHERE email = ? OR user_name = ? LIMIT 1`, clean, clean).Scan(&uid, &activeInt); err != nil {
		return AccessContext{}, false, false
	}
	if activeInt == 0 {
		return AccessContext{Role: "revoked", CanAdmin: false, CanWriteVEX: false, RBACEnabled: true}, true, true
	}

	rows, err := s.query(ctx, `
		SELECT g.karon_role, g.karon_team
		FROM scim_groups g
		JOIN scim_group_members m ON m.group_id = g.id
		WHERE m.user_id = ?
	`, uid)
	if err != nil {
		return AccessContext{}, false, false
	}
	defer rows.Close()

	isAdmin := false
	isAuditor := false
	teamSet := map[string]bool{}
	groupCount := 0
	for rows.Next() {
		var role, team string
		if rows.Scan(&role, &team) != nil {
			continue
		}
		groupCount++
		switch strings.ToLower(strings.TrimSpace(role)) {
		case "admin":
			isAdmin = true
		case "team_member":
			if t := strings.TrimSpace(team); t != "" {
				teamSet[t] = true
			}
		default:
			isAuditor = true
		}
	}
	if groupCount == 0 {
		return AccessContext{}, false, false
	}
	if isAdmin {
		return buildAccessContext("admin", nil, true, false), true, false
	}
	if len(teamSet) > 0 && !isAuditor {
		teams := make([]string, 0, len(teamSet))
		for t := range teamSet {
			teams = append(teams, t)
		}
		sort.Strings(teams)
		return buildAccessContext("team_member", teams, true, false), true, false
	}
	return buildAccessContext("security_auditor", nil, true, false), true, false
}

// writeSCIMJSON writes an RFC 7644 application/scim+json response.
func writeSCIMJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
