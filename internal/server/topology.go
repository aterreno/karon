package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// TopologyNode represents either a monitored application or a discovered downstream datastore/external service.
type TopologyNode struct {
	ID           string   `json:"id"`
	Label        string   `json:"label"`
	Kind         string   `json:"kind"` // app, datastore, external
	Environment  string   `json:"environment,omitempty"`
	Team         string   `json:"team,omitempty"`
	BusinessUnit string   `json:"business_unit,omitempty"`
	Criticality  string   `json:"criticality,omitempty"`
	Exposure     string   `json:"exposure,omitempty"` // internet-exposed, network-exposed, local-only
	Runtimes     []string `json:"runtimes,omitempty"`
	CriticalCVEs int      `json:"critical_cves"`
	KEVCount     int      `json:"kev_count"`
	PostureCount int      `json:"posture_count"`
	HasEOL       bool     `json:"has_eol"`
	RiskTier     string   `json:"risk_tier"` // critical, high, medium, clean
}

// TopologyEdge represents a live observed TCP dependency between two nodes.
type TopologyEdge struct {
	ID           string `json:"id"`
	SourceID     string `json:"source_id"`
	TargetID     string `json:"target_id"`
	Protocol     string `json:"protocol"`
	Port         int    `json:"port"`
	IsAttackPath bool   `json:"is_attack_path"`
}

// AttackPath describes an active blast-radius chain from an exposed or KEV-affected entry point to a Tier-1 service or datastore.
type AttackPath struct {
	ID          string   `json:"id"`
	Severity    string   `json:"severity"` // CRITICAL, HIGH
	EntryAppID  string   `json:"entry_app_id"`
	EntryLabel  string   `json:"entry_label"`
	TargetLabel string   `json:"target_label"`
	NodeIDs     []string `json:"node_ids"`
	Summary     string   `json:"summary"`
	Reason      string   `json:"reason"`
}

// ServiceTopologyResponse powers the interactive Live Dependency & Attack-Path Graph.
type ServiceTopologyResponse struct {
	Nodes          []TopologyNode `json:"nodes"`
	Edges          []TopologyEdge `json:"edges"`
	AttackPaths    []AttackPath   `json:"attack_paths"`
	TotalServices  int            `json:"total_services"`
	TotalEdges     int            `json:"total_edges"`
	DatastoreCount int            `json:"datastore_count"`
}

// GetServiceTopology builds the live service-to-service & datastore dependency graph plus blast-radius attack paths.
func (s *Store) GetServiceTopology(ctx context.Context) (*ServiceTopologyResponse, error) {
	apps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	vulns, _ := s.ListVulnerabilities(ctx, "", "", "")
	posture, _ := s.GetPostureSummary(ctx, "", "")

	// Map host IPs & hostnames -> owning app_ids for resolving raw TCP remote_ip edges to real Karon apps
	ipToApp := map[string]string{}
	hostToApp := map[string]string{}
	if rows, err := s.query(ctx, `
		SELECT DISTINCT p.app_id, h.hostname, h.ip_addresses_json
		FROM processes p
		JOIN hosts h ON p.host_id = h.id
	`); err == nil {
		for rows.Next() {
			var aid, hname, ipsRaw string
			if rows.Scan(&aid, &hname, &ipsRaw) == nil {
				if hname != "" {
					hostToApp[strings.ToLower(hname)] = aid
				}
				var ips []string
				_ = json.Unmarshal([]byte(ipsRaw), &ips)
				for _, ip := range ips {
					if ip != "" && ip != "127.0.0.1" && ip != "::1" {
						ipToApp[ip] = aid
					}
				}
			}
		}
		rows.Close()
	}

	kevByApp := map[string]int{}
	expByApp := map[string]string{}
	for _, v := range vulns {
		if v.IsSuppressed {
			continue
		}
		for _, br := range v.BlastRadius {
			if v.IsKEV {
				kevByApp[br.AppID]++
			}
			if exposureTierRank(br.Exposure) > exposureTierRank(expByApp[br.AppID]) {
				expByApp[br.AppID] = br.Exposure
			}
		}
	}
	postureByApp := map[string]int{}
	if posture != nil {
		for _, f := range posture.Findings {
			postureByApp[f.AppID]++
		}
	}

	nodeMap := map[string]*TopologyNode{}
	for _, a := range apps {
		exp := expByApp[a.ID]
		if a.Tags != nil && strings.EqualFold(a.Tags["internet-facing"], "true") {
			exp = "internet-exposed"
		}
		if exp == "" {
			exp = "network-exposed"
		}
		crit := a.VulnCounts["CRITICAL"]
		kevs := kevByApp[a.ID]
		pc := postureByApp[a.ID]
		riskTier := "clean"
		switch {
		case kevs > 0 || crit > 0:
			riskTier = "critical"
		case a.HasEOL || pc > 0 || a.VulnCounts["HIGH"] > 0:
			riskTier = "high"
		case a.VulnCounts["MEDIUM"] > 0:
			riskTier = "medium"
		}
		nodeMap[a.ID] = &TopologyNode{
			ID:           a.ID,
			Label:        a.Name,
			Kind:         "app",
			Environment:  a.Environment,
			Team:         a.Team,
			BusinessUnit: a.BusinessUnit,
			Criticality:  a.Criticality,
			Exposure:     exp,
			Runtimes:     a.Runtimes,
			CriticalCVEs: crit,
			KEVCount:     kevs,
			PostureCount: pc,
			HasEOL:       a.HasEOL,
			RiskTier:     riskTier,
		}
	}

	// Query raw observed outbound TCP edges & resolve targets
	edges := []TopologyEdge{}
	seenEdge := map[string]bool{}
	adj := map[string][]TopologyEdge{}

	if rows, err := s.query(ctx, `
		SELECT source_app_id, target_app_id, target_ip, target_host, target_port, protocol
		FROM service_edges
		ORDER BY source_app_id ASC, target_port ASC
	`); err == nil {
		for rows.Next() {
			var srcApp, tgtApp, tgtIP, tgtHost, proto string
			var port int
			if rows.Scan(&srcApp, &tgtApp, &tgtIP, &tgtHost, &port, &proto) != nil {
				continue
			}
			if _, ok := nodeMap[srcApp]; !ok {
				continue
			}
			targetID := tgtApp
			if targetID == "" && tgtIP != "" {
				targetID = ipToApp[tgtIP]
			}
			if targetID == "" && tgtHost != "" {
				targetID = hostToApp[strings.ToLower(tgtHost)]
			}
			// Match by app name prefix if target_host looks like a service name or K8s DNS (e.g. "order-fulfilment-api.prod.svc.cluster.local")
			if targetID == "" && tgtHost != "" {
				lowHost := strings.ToLower(strings.TrimSpace(tgtHost))
				// Normalize "namespace/service" or "service.namespace.svc.cluster.local" -> "service"
				svcBase := lowHost
				if idx := strings.Index(svcBase, "/"); idx >= 0 {
					svcBase = svcBase[idx+1:]
				}
				if idx := strings.Index(svcBase, "."); idx > 0 {
					svcBase = svcBase[:idx]
				}
				for _, a := range apps {
					lowApp := strings.ToLower(a.Name)
					if lowApp == lowHost || lowApp == svcBase || strings.HasPrefix(lowHost, lowApp+".") {
						targetID = a.ID
						break
					}
				}
			}

			// Otherwise create a datastore or external target node
			if targetID == "" {
				kind := "external"
				if isDatastoreProto(proto) {
					kind = "datastore"
				}
				labelHost := firstNonEmpty(tgtHost, tgtIP)
				targetID = fmt.Sprintf("%s::%s:%d", kind, proto, port)
				if labelHost != "" {
					targetID = fmt.Sprintf("%s::%s:%d", kind, labelHost, port)
				}
				if _, exists := nodeMap[targetID]; !exists {
					lbl := fmt.Sprintf("%s (%s:%d)", strings.ToUpper(proto), labelHost, port)
					if labelHost == "" {
						lbl = fmt.Sprintf("%s :%d", strings.ToUpper(proto), port)
					}
					nodeMap[targetID] = &TopologyNode{
						ID:          targetID,
						Label:       lbl,
						Kind:        kind,
						Criticality: "tier-1",
						RiskTier:    "medium",
					}
				}
			}
			if targetID == srcApp {
				continue
			}
			ek := fmt.Sprintf("%s->%s:%d", srcApp, targetID, port)
			if seenEdge[ek] {
				continue
			}
			seenEdge[ek] = true
			edge := TopologyEdge{
				ID:       ek,
				SourceID: srcApp,
				TargetID: targetID,
				Protocol: firstNonEmpty(proto, "tcp"),
				Port:     port,
			}
			edges = append(edges, edge)
			adj[srcApp] = append(adj[srcApp], edge)
		}
		rows.Close()
	}

	// Compute live Attack Paths: starting from internet-exposed OR KEV-affected apps reaching Tier-1 / datastores (up to 3 hops)
	attackPaths := []AttackPath{}
	attackEdgeIDs := map[string]bool{}
	seenPath := map[string]bool{}

	for _, start := range nodeMap {
		if start.Kind != "app" {
			continue
		}
		isHighRiskEntry := start.KEVCount > 0 ||
			(start.Exposure == "internet-exposed" && (start.CriticalCVEs > 0 || start.HasEOL || start.PostureCount > 0)) ||
			(start.Exposure == "network-exposed" && start.CriticalCVEs > 0)
		if !isHighRiskEntry {
			continue
		}
		type queueItem struct {
			nodeID  string
			path    []string
			edgeIDs []string
		}
		queue := []queueItem{{nodeID: start.ID, path: []string{start.ID}}}
		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]
			if len(curr.path) > 4 {
				continue
			}
			for _, e := range adj[curr.nodeID] {
				if containsStr(curr.path, e.TargetID) {
					continue
				}
				nextPath := append(append([]string{}, curr.path...), e.TargetID)
				nextEdges := append(append([]string{}, curr.edgeIDs...), e.ID)
				tgt := nodeMap[e.TargetID]
				if tgt == nil {
					continue
				}
				if tgt.Kind == "datastore" || tgt.Criticality == "tier-1" {
					sig := strings.Join(nextPath, "->")
					if !seenPath[sig] {
						seenPath[sig] = true
						for _, eid := range nextEdges {
							attackEdgeIDs[eid] = true
						}
						sev := "HIGH"
						reason := "Internet-exposed / EOL workload with live outbound path to Tier-1 / datastore"
						if start.KEVCount > 0 {
							sev = "CRITICAL"
							reason = fmt.Sprintf("Actively exploited CISA KEV (%d) on entry workload with live path to %s", start.KEVCount, tgt.Label)
						}
						labels := make([]string, 0, len(nextPath))
						for _, nid := range nextPath {
							if n := nodeMap[nid]; n != nil {
								labels = append(labels, n.Label)
							}
						}
						attackPaths = append(attackPaths, AttackPath{
							ID:          fmt.Sprintf("ap-%d", len(attackPaths)+1),
							Severity:    sev,
							EntryAppID:  start.ID,
							EntryLabel:  start.Label,
							TargetLabel: tgt.Label,
							NodeIDs:     nextPath,
							Summary:     strings.Join(labels, " → "),
							Reason:      reason,
						})
					}
				}
				queue = append(queue, queueItem{nodeID: e.TargetID, path: nextPath, edgeIDs: nextEdges})
			}
		}
	}

	for i := range edges {
		if attackEdgeIDs[edges[i].ID] {
			edges[i].IsAttackPath = true
		}
	}

	nodes := make([]TopologyNode, 0, len(nodeMap))
	datastores := 0
	for _, n := range nodeMap {
		if n.Kind == "datastore" {
			datastores++
		}
		nodes = append(nodes, *n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Kind != nodes[j].Kind {
			return nodes[i].Kind < nodes[j].Kind
		}
		return nodes[i].Label < nodes[j].Label
	})
	sort.Slice(attackPaths, func(i, j int) bool {
		if attackPaths[i].Severity != attackPaths[j].Severity {
			return attackPaths[i].Severity < attackPaths[j].Severity // CRITICAL before HIGH
		}
		return attackPaths[i].Summary < attackPaths[j].Summary
	})

	return &ServiceTopologyResponse{
		Nodes:          nodes,
		Edges:          edges,
		AttackPaths:    attackPaths,
		TotalServices:  len(apps),
		TotalEdges:     len(edges),
		DatastoreCount: datastores,
	}, nil
}

func isDatastoreProto(proto string) bool {
	switch strings.ToLower(proto) {
	case "postgres", "oracle", "mssql", "mysql", "redis", "mongodb", "kafka", "rabbitmq", "activemq", "db2", "ibm-mq", "elasticsearch", "memcached":
		return true
	default:
		return false
	}
}
