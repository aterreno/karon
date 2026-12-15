package server

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// VEXStatement captures an AppSec vulnerability triage or risk-acceptance decision with mandatory expiry tracking.
type VEXStatement struct {
	ID              int64  `json:"id"`
	CVEID           string `json:"cve_id"`
	AppID           string `json:"app_id"`
	AppName         string `json:"app_name,omitempty"`
	Team            string `json:"team,omitempty"`
	Status          string `json:"status"` // not_affected, risk_accepted, in_triage, fixed_pending_deploy
	Justification   string `json:"justification,omitempty"`
	ImpactStatement string `json:"impact_statement,omitempty"`
	Author          string `json:"author,omitempty"`
	ExpiresAt       string `json:"expires_at,omitempty"`
	IsExpired       bool   `json:"is_expired"`
	CreatedAt       string `json:"created_at,omitempty"`
	UpdatedAt       string `json:"updated_at,omitempty"`
}

// IsSuppressing returns true when a VEX statement actively suppresses policy/alert noise and has not expired.
func (v VEXStatement) IsSuppressing() bool {
	if v.IsExpired {
		return false
	}
	return v.Status == "not_affected" || v.Status == "risk_accepted"
}

// OpenVEXDocument follows the standard OpenVEX v0.2.0 specification for auditor/tool interoperability.
type OpenVEXDocument struct {
	Context    string             `json:"@context"`
	ID         string             `json:"@id"`
	Author     string             `json:"author"`
	Timestamp  string             `json:"timestamp"`
	Version    int                `json:"version"`
	Tooling    string             `json:"tooling"`
	Statements []OpenVEXStatement `json:"statements"`
}

type OpenVEXStatement struct {
	Vulnerability   map[string]string   `json:"vulnerability"`
	Products        []map[string]string `json:"products"`
	Status          string              `json:"status"`
	Justification   string              `json:"justification,omitempty"`
	ImpactStatement string              `json:"impact_statement,omitempty"`
	ActionStatement string              `json:"action_statement,omitempty"`
	Timestamp       string              `json:"timestamp"`
}

// UpsertVEXStatement creates or updates a VEX triage / risk-acceptance record.
func (s *Store) UpsertVEXStatement(ctx context.Context, in VEXStatement) (*VEXStatement, error) {
	in.CVEID = strings.ToUpper(strings.TrimSpace(in.CVEID))
	in.AppID = strings.TrimSpace(in.AppID)
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.CVEID == "" || in.AppID == "" {
		return nil, fmt.Errorf("cve_id and app_id are required")
	}
	switch in.Status {
	case "not_affected", "risk_accepted", "in_triage", "fixed_pending_deploy":
	default:
		return nil, fmt.Errorf("invalid VEX status %q (expected not_affected, risk_accepted, in_triage, fixed_pending_deploy)", in.Status)
	}
	if in.Status == "risk_accepted" && strings.TrimSpace(in.ExpiresAt) == "" {
		return nil, fmt.Errorf("expires_at (RFC3339 or YYYY-MM-DD) is mandatory for risk_accepted exceptions")
	}
	if in.ExpiresAt != "" {
		if _, err := parseVEXExpiry(in.ExpiresAt); err != nil {
			return nil, fmt.Errorf("invalid expires_at format: %w", err)
		}
	}
	if in.Author == "" {
		in.Author = "appsec-operator"
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)

	_, err := s.exec(ctx, `
		INSERT INTO vex_statements (cve_id, app_id, status, justification, impact_statement, author, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cve_id, app_id) DO UPDATE SET
			status=excluded.status,
			justification=excluded.justification,
			impact_statement=excluded.impact_statement,
			author=excluded.author,
			expires_at=excluded.expires_at,
			updated_at=excluded.updated_at
	`, in.CVEID, in.AppID, in.Status, in.Justification, in.ImpactStatement, in.Author, in.ExpiresAt, nowStr, nowStr)
	if err != nil {
		return nil, err
	}

	items, err := s.ListVEXStatements(ctx, in.AppID)
	if err != nil {
		return &in, nil
	}
	for _, it := range items {
		if it.CVEID == in.CVEID && it.AppID == in.AppID {
			return &it, nil
		}
	}
	return &in, nil
}

// GetVEXStatement retrieves a single VEX statement by ID (with owning app team for RBAC checks).
func (s *Store) GetVEXStatement(ctx context.Context, id int64) (*VEXStatement, error) {
	var st VEXStatement
	err := s.queryRow(ctx, `
		SELECT v.id, v.cve_id, v.app_id, COALESCE(a.name, ''), COALESCE(a.team, ''),
		       v.status, v.justification, v.impact_statement, v.author, v.expires_at, v.created_at, v.updated_at
		FROM vex_statements v
		LEFT JOIN apps a ON v.app_id = a.id
		WHERE v.id = ?
	`, id).Scan(
		&st.ID, &st.CVEID, &st.AppID, &st.AppName, &st.Team,
		&st.Status, &st.Justification, &st.ImpactStatement, &st.Author, &st.ExpiresAt, &st.CreatedAt, &st.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	st.IsExpired = isVEXExpired(st.ExpiresAt, time.Now().UTC())
	return &st, nil
}

// DeleteVEXStatement removes a VEX statement by ID.
func (s *Store) DeleteVEXStatement(ctx context.Context, id int64) error {
	_, err := s.exec(ctx, `DELETE FROM vex_statements WHERE id = ?`, id)
	return err
}

// ListVEXStatements returns all recorded VEX statements, dynamically flagging expired exceptions.
func (s *Store) ListVEXStatements(ctx context.Context, appFilter string) ([]VEXStatement, error) {
	where := `WHERE 1=1`
	var args []any
	if aid := strings.TrimSpace(appFilter); aid != "" {
		where += ` AND v.app_id = ?`
		args = append(args, aid)
	}
	rows, err := s.query(ctx, `
		SELECT v.id, v.cve_id, v.app_id, COALESCE(a.name, ''), COALESCE(a.team, ''),
		       v.status, v.justification, v.impact_statement, v.author, v.expires_at, v.created_at, v.updated_at
		FROM vex_statements v
		LEFT JOIN apps a ON v.app_id = a.id
		`+where+`
		ORDER BY v.updated_at DESC, v.id DESC
	`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	out := []VEXStatement{}
	for rows.Next() {
		var st VEXStatement
		if err := rows.Scan(
			&st.ID, &st.CVEID, &st.AppID, &st.AppName, &st.Team,
			&st.Status, &st.Justification, &st.ImpactStatement, &st.Author, &st.ExpiresAt, &st.CreatedAt, &st.UpdatedAt,
		); err != nil {
			return nil, err
		}
		st.IsExpired = isVEXExpired(st.ExpiresAt, now)
		out = append(out, st)
	}
	return out, nil
}

// ActiveVEXMap returns a lookup map keyed by "CVE-ID|app_id" containing only non-expired statements.
func (s *Store) ActiveVEXMap(ctx context.Context) (map[string]VEXStatement, error) {
	all, err := s.ListVEXStatements(ctx, "")
	if err != nil {
		return map[string]VEXStatement{}, err
	}
	out := make(map[string]VEXStatement, len(all))
	for _, st := range all {
		if !st.IsExpired {
			out[st.CVEID+"|"+st.AppID] = st
		}
	}
	return out, nil
}

// BuildOpenVEXDocument exports active Karon triage statements in standard OpenVEX v0.2.0 format.
func (s *Store) BuildOpenVEXDocument(ctx context.Context) (*OpenVEXDocument, error) {
	items, err := s.ListVEXStatements(ctx, "")
	if err != nil {
		return nil, err
	}
	return buildOpenVEXFromItems(items), nil
}

func buildOpenVEXFromItems(items []VEXStatement) *OpenVEXDocument {
	now := time.Now().UTC().Format(time.RFC3339)
	doc := &OpenVEXDocument{
		Context:    "https://openvex.dev/ns/v0.2.0",
		ID:         fmt.Sprintf("https://karon.io/vex/%d", time.Now().UTC().Unix()),
		Author:     "Karon Runtime & CVE Atlas",
		Timestamp:  now,
		Version:    1,
		Tooling:    "karon-server",
		Statements: make([]OpenVEXStatement, 0, len(items)),
	}
	for _, st := range items {
		if st.IsExpired {
			continue
		}
		ovStatus := "under_investigation"
		action := ""
		switch st.Status {
		case "not_affected":
			ovStatus = "not_affected"
		case "fixed_pending_deploy":
			ovStatus = "fixed"
		case "risk_accepted":
			ovStatus = "affected"
			action = fmt.Sprintf("Risk accepted by %s until %s: %s", st.Author, st.ExpiresAt, st.ImpactStatement)
		}
		doc.Statements = append(doc.Statements, OpenVEXStatement{
			Vulnerability:   map[string]string{"name": st.CVEID},
			Products:        []map[string]string{{"@id": "pkg:karon/" + st.AppID}},
			Status:          ovStatus,
			Justification:   st.Justification,
			ImpactStatement: st.ImpactStatement,
			ActionStatement: action,
			Timestamp:       firstNonEmpty(st.UpdatedAt, now),
		})
	}
	return doc
}

func parseVEXExpiry(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(24*time.Hour - time.Second), nil
	}
	return time.Time{}, fmt.Errorf("expected YYYY-MM-DD or RFC3339 timestamp")
}

func isVEXExpired(raw string, now time.Time) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	exp, err := parseVEXExpiry(raw)
	if err != nil {
		return false
	}
	return now.After(exp)
}
