import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Building2,
  ChevronRight,
  Crosshair,
  Database,
  Download,
  ExternalLink,
  Filter,
  GitFork,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api } from '../api';
import type { AppSummary, ServiceTopologyResponse, TopologyNode } from '../types';
import { AgeBadge, EnvBadge, PlatformBadge, RuntimeBadge, ShadowBadge, VulnCountPills } from './Badges';

interface Props {
  apps: AppSummary[];
  onSelectApp: (appId: string) => void;
}

function DependencyGraph({
  topo,
  onSelectApp,
}: {
  topo: ServiceTopologyResponse;
  onSelectApp: (appId: string) => void;
}) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [protoFilter, setProtoFilter] = useState<string>('all');
  const [attackOnly, setAttackOnly] = useState<boolean>(false);
  const [focusedNodeId, setFocusedNodeId] = useState<string | null>(null);

  const allEdges = topo.edges || [];
  const allNodes = topo.nodes || [];

  // Build unique protocol counts from all edges
  const protocolCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const e of allEdges) {
      const proto = (e.protocol || 'tcp').toLowerCase();
      counts.set(proto, (counts.get(proto) || 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [allEdges]);

  // Apply protocol & attack-path edge filters
  const edges = useMemo(() => {
    return allEdges.filter((e) => {
      if (protoFilter !== 'all' && (e.protocol || 'tcp').toLowerCase() !== protoFilter) {
        return false;
      }
      if (attackOnly && !e.is_attack_path) {
        return false;
      }
      return true;
    });
  }, [allEdges, protoFilter, attackOnly]);

  const connectedIds = new Set<string>();
  for (const e of edges) {
    connectedIds.add(e.source_id);
    connectedIds.add(e.target_id);
  }
  const activeNodes = allNodes.filter((n) => connectedIds.has(n.id));
  const nodeById = useMemo(() => {
    const m = new Map<string, TopologyNode>();
    for (const n of allNodes) m.set(n.id, n);
    return m;
  }, [allNodes]);

  // Compute bidirectional BFS blast-radius highlight sets when a datastore or app node is focused
  const blastHighlight = useMemo(() => {
    if (!focusedNodeId || !connectedIds.has(focusedNodeId)) {
      return null;
    }
    const upstreamNodes = new Set<string>();
    const downstreamNodes = new Set<string>();
    const highlightedEdgeIds = new Set<string>();

    // Walk upstream (who depends on focusedNodeId?)
    const upQueue = [focusedNodeId];
    const upVisited = new Set<string>([focusedNodeId]);
    while (upQueue.length > 0) {
      const cur = upQueue.shift()!;
      for (const e of edges) {
        if (e.target_id === cur) {
          highlightedEdgeIds.add(e.id);
          if (!upVisited.has(e.source_id)) {
            upVisited.add(e.source_id);
            upstreamNodes.add(e.source_id);
            upQueue.push(e.source_id);
          }
        }
      }
    }

    // Walk downstream (what does focusedNodeId call?)
    const downQueue = [focusedNodeId];
    const downVisited = new Set<string>([focusedNodeId]);
    while (downQueue.length > 0) {
      const cur = downQueue.shift()!;
      for (const e of edges) {
        if (e.source_id === cur) {
          highlightedEdgeIds.add(e.id);
          if (!downVisited.has(e.target_id)) {
            downVisited.add(e.target_id);
            downstreamNodes.add(e.target_id);
            downQueue.push(e.target_id);
          }
        }
      }
    }

    const allHighlightedNodes = new Set<string>([focusedNodeId, ...upstreamNodes, ...downstreamNodes]);
    let kevOnPath = 0;
    for (const id of allHighlightedNodes) {
      kevOnPath += nodeById.get(id)?.kev_count || 0;
    }

    return {
      focused: nodeById.get(focusedNodeId),
      upstreamNodes,
      downstreamNodes,
      allHighlightedNodes,
      highlightedEdgeIds,
      kevOnPath,
    };
  }, [focusedNodeId, edges, nodeById]);

  const entryNodes = activeNodes.filter(
    (n) => n.kind === 'app' && (n.exposure === 'internet-exposed' || n.kev_count > 0)
  );
  const entrySet = new Set(entryNodes.map((n) => n.id));
  const midNodes = activeNodes.filter((n) => n.kind === 'app' && !entrySet.has(n.id));
  const dataNodes = activeNodes.filter((n) => n.kind !== 'app');

  const columns: { title: string; nodes: TopologyNode[]; x: number }[] = [
    { title: 'EXPOSED / KEV ENTRY', nodes: entryNodes, x: 140 },
    { title: 'INTERNAL SERVICES', nodes: midNodes, x: 470 },
    { title: 'DATASTORES & TARGETS', nodes: dataNodes, x: 800 },
  ];

  const maxRows = Math.max(3, entryNodes.length, midNodes.length, dataNodes.length);
  const svgW = 960;
  const svgH = Math.max(320, maxRows * 74 + 70);

  const pos: Record<string, { x: number; y: number }> = {};
  for (const col of columns) {
    const gap = (svgH - 70) / Math.max(1, col.nodes.length);
    col.nodes.forEach((n, idx) => {
      pos[n.id] = { x: col.x, y: 55 + gap * idx + gap / 2 };
    });
  }

  const nodeColor = (n: TopologyNode) => {
    if (n.kind === 'datastore') return { fill: '#082f49', stroke: '#38bdf8', text: '#bae6fd' };
    if (n.risk_tier === 'critical') return { fill: '#4c0519', stroke: '#fb7185', text: '#fecdd3' };
    if (n.risk_tier === 'high') return { fill: '#451a03', stroke: '#f59e0b', text: '#fde68a' };
    return { fill: '#0f172a', stroke: '#6366f1', text: '#e0e7ff' };
  };

  const buildStandaloneSVG = (): string | null => {
    const svgEl = svgRef.current;
    if (!svgEl) return null;
    const clone = svgEl.cloneNode(true) as SVGSVGElement;
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    clone.setAttribute('width', String(svgW));
    clone.setAttribute('height', String(svgH));
    const bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    bg.setAttribute('width', '100%');
    bg.setAttribute('height', '100%');
    bg.setAttribute('fill', '#020617');
    clone.insertBefore(bg, clone.firstChild);
    return new XMLSerializer().serializeToString(clone);
  };

  const handleExportSVG = () => {
    const xml = buildStandaloneSVG();
    if (!xml) return;
    const blob = new Blob([xml], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `karon-topology-${new Date().toISOString().slice(0, 10)}.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleExportPNG = () => {
    const xml = buildStandaloneSVG();
    if (!xml) return;
    const svgBlob = new Blob([xml], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(svgBlob);
    const img = new Image();
    img.onload = () => {
      const scale = 2;
      const canvas = document.createElement('canvas');
      canvas.width = svgW * scale;
      canvas.height = svgH * scale;
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.fillStyle = '#020617';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.scale(scale, scale);
        ctx.drawImage(img, 0, 0, svgW, svgH);
        const pngUrl = canvas.toDataURL('image/png');
        const a = document.createElement('a');
        a.href = pngUrl;
        a.download = `karon-topology-${new Date().toISOString().slice(0, 10)}.png`;
        document.body.appendChild(a);
        a.click();
        a.remove();
      }
      URL.revokeObjectURL(url);
    };
    img.src = url;
  };

  if (allEdges.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-xs text-slate-400">
        No established outbound TCP dependencies reported yet. Run karon-agent on active multi-tier hosts to map live
        service-to-service traffic.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Interactive Protocol Filter + Blast-Radius Hint + SVG/PNG Export Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            <Filter className="h-3.5 w-3.5 text-indigo-400" /> Protocol:
          </span>
          <button
            onClick={() => setProtoFilter('all')}
            className={`rounded-md px-2.5 py-1 font-mono text-[11px] transition ${
              protoFilter === 'all'
                ? 'bg-indigo-600 font-semibold text-white'
                : 'bg-slate-950 text-slate-300 hover:bg-slate-800'
            }`}
          >
            All ({allEdges.length})
          </button>
          {protocolCounts.map(([proto, count]) => (
            <button
              key={proto}
              onClick={() => setProtoFilter(proto)}
              className={`rounded-md px-2.5 py-1 font-mono text-[11px] transition ${
                protoFilter === proto
                  ? 'bg-cyan-600 font-semibold text-white'
                  : 'bg-slate-950 text-slate-300 hover:bg-slate-800'
              }`}
            >
              {proto} ({count})
            </button>
          ))}
          <button
            onClick={() => setAttackOnly((v) => !v)}
            className={`ml-1 inline-flex items-center gap-1 rounded-md border px-2.5 py-1 font-mono text-[11px] transition ${
              attackOnly
                ? 'border-rose-500 bg-rose-600/25 font-semibold text-rose-200'
                : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-rose-500/50'
            }`}
          >
            <ShieldAlert className="h-3 w-3" /> Attack Paths Only
          </button>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleExportSVG}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-indigo-500 hover:text-white"
            title="Download standalone SVG architecture diagram"
          >
            <Download className="h-3.5 w-3.5 text-indigo-400" /> Export SVG
          </button>
          <button
            onClick={handleExportPNG}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-cyan-500 hover:text-white"
            title="Download 2x Retina PNG architecture diagram"
          >
            <Download className="h-3.5 w-3.5 text-cyan-400" /> Export PNG
          </button>
        </div>
      </div>

      {/* Blast-Radius Highlight Banner when a Datastore or App node is selected */}
      {blastHighlight?.focused ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-500/40 bg-cyan-950/25 px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2.5">
            <Crosshair className="h-4 w-4 text-cyan-400" />
            <span className="font-semibold text-white">Blast-Radius Focus:</span>
            <span className="rounded bg-slate-900 px-2 py-0.5 font-mono font-bold text-cyan-200">
              {blastHighlight.focused.label}
            </span>
            <span className="font-mono text-slate-300">
              {blastHighlight.upstreamNodes.size} upstream dependent{blastHighlight.upstreamNodes.size === 1 ? '' : 's'}{' '}
              · {blastHighlight.downstreamNodes.size} downstream target
              {blastHighlight.downstreamNodes.size === 1 ? '' : 's'}
              {blastHighlight.kevOnPath > 0 && (
                <span className="ml-1.5 rounded bg-rose-600/30 px-1.5 py-0.5 font-bold text-rose-200">
                  {blastHighlight.kevOnPath} CISA KEV on path
                </span>
              )}
            </span>
          </div>
          <div className="flex items-center gap-2">
            {blastHighlight.focused.kind === 'app' && (
              <button
                onClick={() => onSelectApp(blastHighlight.focused!.id)}
                className="inline-flex items-center gap-1 rounded-md bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-500"
              >
                Open App Detail <ExternalLink className="h-3 w-3" />
              </button>
            )}
            <button
              onClick={() => setFocusedNodeId(null)}
              className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:text-white"
            >
              <X className="h-3 w-3" /> Clear Focus
            </button>
          </div>
        </div>
      ) : (
        <div className="text-[11px] text-slate-500">
          Tip: Click any datastore or service node below to highlight its full upstream &amp; downstream blast radius.
        </div>
      )}

      {activeNodes.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-xs text-slate-400">
          No edges match the active filter ({protoFilter}
          {attackOnly ? ', attack paths only' : ''}).
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/80 p-4">
          <svg
            ref={svgRef}
            viewBox={`0 0 ${svgW} ${svgH}`}
            className="min-w-[760px] w-full"
            role="img"
            aria-label="Live Service Dependency and Attack-Path Graph"
          >
            <defs>
              <marker id="arrow-normal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
              </marker>
              <marker id="arrow-attack" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#fb7185" />
              </marker>
              <marker id="arrow-focus" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
              </marker>
            </defs>

            {columns.map((c) => (
              <text
                key={c.title}
                x={c.x}
                y={24}
                textAnchor="middle"
                fill="#94a3b8"
                fontSize="11"
                fontWeight="700"
                fontFamily="monospace"
              >
                {c.title}
              </text>
            ))}

            {edges.map((e) => {
              const s = pos[e.source_id];
              const t = pos[e.target_id];
              if (!s || !t) return null;
              const x1 = s.x + 92;
              const x2 = t.x - 92;
              const mx = (x1 + x2) / 2;
              const dy = Math.abs(s.y - t.y) < 10 && Math.abs(s.x - t.x) < 10 ? 35 : 0;
              const pathD =
                s.x === t.x
                  ? `M ${s.x + 90} ${s.y} C ${s.x + 150} ${s.y}, ${t.x + 150} ${t.y}, ${t.x + 90} ${t.y}`
                  : `M ${x1} ${s.y} C ${mx} ${s.y - dy}, ${mx} ${t.y + dy}, ${x2} ${t.y}`;
              const isHighlighted = !blastHighlight || blastHighlight.highlightedEdgeIds.has(e.id);
              const edgeStroke =
                blastHighlight && isHighlighted
                  ? e.is_attack_path
                    ? '#fb7185'
                    : '#38bdf8'
                  : e.is_attack_path
                    ? '#fb7185'
                    : '#475569';
              const marker =
                blastHighlight && isHighlighted
                  ? e.is_attack_path
                    ? 'url(#arrow-attack)'
                    : 'url(#arrow-focus)'
                  : e.is_attack_path
                    ? 'url(#arrow-attack)'
                    : 'url(#arrow-normal)';
              return (
                <g key={e.id} opacity={isHighlighted ? 1 : 0.14}>
                  <path
                    d={pathD}
                    fill="none"
                    stroke={edgeStroke}
                    strokeWidth={blastHighlight && isHighlighted ? 2.6 : e.is_attack_path ? 2.4 : 1.5}
                    strokeDasharray={e.is_attack_path ? '6 3' : undefined}
                    markerEnd={marker}
                  />
                  <text
                    x={(s.x + t.x) / 2}
                    y={(s.y + t.y) / 2 - 5}
                    textAnchor="middle"
                    fill={e.is_attack_path ? '#fda4af' : blastHighlight && isHighlighted ? '#7dd3fc' : '#94a3b8'}
                    fontSize="9.5"
                    fontFamily="monospace"
                  >
                    {e.protocol}:{e.port}
                  </text>
                </g>
              );
            })}

            {activeNodes.map((n) => {
              const p = pos[n.id];
              if (!p) return null;
              const c = nodeColor(n);
              const isSelected = focusedNodeId === n.id;
              const isHighlighted = !blastHighlight || blastHighlight.allHighlightedNodes.has(n.id);
              return (
                <g
                  key={n.id}
                  transform={`translate(${p.x - 90}, ${p.y - 24})`}
                  onClick={() => setFocusedNodeId((cur) => (cur === n.id ? null : n.id))}
                  onDoubleClick={() => n.kind === 'app' && onSelectApp(n.id)}
                  style={{ cursor: 'pointer' }}
                  opacity={isHighlighted ? 1 : 0.18}
                  role="button"
                  aria-label={`Focus blast radius for ${n.label}`}
                >
                  <rect
                    width="180"
                    height="48"
                    rx="10"
                    fill={c.fill}
                    stroke={isSelected ? '#38bdf8' : c.stroke}
                    strokeWidth={isSelected ? 3 : n.kev_count > 0 ? 2 : 1.3}
                  />
                  <text x="10" y="20" fill={c.text} fontSize="11.5" fontWeight="700" fontFamily="monospace">
                    {n.label.length > 22 ? n.label.slice(0, 21) + '…' : n.label}
                  </text>
                  <text x="10" y="36" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
                    {n.kind === 'datastore'
                      ? 'LIVE DATASTORE'
                      : `${n.kev_count > 0 ? `${n.kev_count} KEV · ` : ''}${n.criticality || 'tier-2'}${
                          n.has_eol ? ' · EOL' : ''
                        }`}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      )}

      {/* Attack Paths Table */}
      {(topo.attack_paths || []).length > 0 && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/15 p-5">
          <div className="mb-3 flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-rose-300">
            <ShieldAlert className="h-4 w-4 text-rose-400" />
            Live Blast-Radius Attack Paths ({topo.attack_paths.length})
          </div>
          <div className="space-y-2">
            {topo.attack_paths.slice(0, 10).map((ap) => (
              <div
                key={ap.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/25 bg-slate-950/75 px-3.5 py-2.5 text-xs"
              >
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                        ap.severity === 'CRITICAL'
                          ? 'bg-rose-600/30 text-rose-200'
                          : 'bg-amber-600/25 text-amber-200'
                      }`}
                    >
                      {ap.severity}
                    </span>
                    <button
                      onClick={() => onSelectApp(ap.entry_app_id)}
                      className="font-mono font-semibold text-white hover:text-indigo-300 hover:underline"
                    >
                      {ap.summary}
                    </button>
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-400">{ap.reason}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export function LandscapeMapPage({ apps, onSelectApp }: Props) {
  const [mode, setMode] = useState<'domains' | 'graph'>('domains');
  const [topo, setTopo] = useState<ServiceTopologyResponse | null>(null);
  const [topoLoading, setTopoLoading] = useState(true);
  const [topoError, setTopoError] = useState('');

  useEffect(() => {
    let cancelled = false;
    setTopoLoading(true);
    setTopoError('');
    api
      .getTopology()
      .then((res) => {
        if (!cancelled) setTopo(res);
      })
      .catch((e) => {
        if (!cancelled) {
          setTopo(null);
          setTopoError(String(e));
        }
      })
      .finally(() => {
        if (!cancelled) setTopoLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [apps]);

  // Group applications by Business Domain / Unit
  const grouped = new Map<string, AppSummary[]>();
  for (const app of apps) {
    const domain = app.business_unit?.trim() || 'Unassigned / General';
    const list = grouped.get(domain) || [];
    list.push(app);
    grouped.set(domain, list);
  }
  const domains = Array.from(grouped.entries()).sort((a, b) => a[0].localeCompare(b[0]));

  const cardBorder = (app: AppSummary) => {
    if ((app.vuln_counts?.CRITICAL || 0) > 0) return 'border-rose-500/50 bg-rose-950/15 hover:border-rose-400';
    if (app.has_shadow) return 'border-fuchsia-500/50 bg-fuchsia-950/15 hover:border-fuchsia-400';
    if ((app.vuln_counts?.HIGH || 0) > 0 || app.has_eol)
      return 'border-amber-500/40 bg-amber-950/10 hover:border-amber-400';
    return 'border-slate-800 bg-slate-900/70 hover:border-indigo-500/50';
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-3 text-xs text-slate-400">
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setMode('domains')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              mode === 'domains' ? 'bg-indigo-600 text-white' : 'bg-slate-950 text-slate-300 hover:bg-slate-800'
            }`}
          >
            <Building2 className="h-3.5 w-3.5" /> Business Domain Matrix ({domains.length})
          </button>
          <button
            onClick={() => setMode('graph')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              mode === 'graph' ? 'bg-indigo-600 text-white' : 'bg-slate-950 text-slate-300 hover:bg-slate-800'
            }`}
          >
            <GitFork className="h-3.5 w-3.5" /> Live Dependency &amp; Attack-Path Graph
            {topo && topo.attack_paths && topo.attack_paths.length > 0 && (
              <span className="rounded bg-rose-600/80 px-1.5 py-0.5 font-mono text-[10px] text-white">
                {topo.attack_paths.length} paths
              </span>
            )}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {topo && (
            <>
              <span className="inline-flex items-center gap-1 font-mono text-cyan-300">
                <Database className="h-3.5 w-3.5" /> {topo.datastore_count} datastores
              </span>
              <span className="inline-flex items-center gap-1 font-mono text-rose-300">
                <AlertTriangle className="h-3.5 w-3.5" /> {topo.total_edges} live TCP edges
              </span>
            </>
          )}
        </div>
      </div>

      {mode === 'graph' && topoLoading && !topo && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-xs text-slate-400">
          Loading live service dependency &amp; attack-path graph...
        </div>
      )}

      {mode === 'graph' && topoError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
          Failed to load topology graph: {topoError}
        </div>
      )}

      {mode === 'graph' && topo && <DependencyGraph topo={topo} onSelectApp={onSelectApp} />}

      {mode === 'domains' && (
        <div className="space-y-6">
          {domains.length === 0 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-500">
              No applications in your current scope yet. Connect a host or daemon to populate the org topology map.
            </div>
          )}
          {domains.map(([domain, domainApps]) => (
            <div key={domain} className="rounded-2xl border border-slate-800/90 bg-slate-900/40 p-5">
              <div className="mb-4 flex items-center justify-between border-b border-slate-800/80 pb-3">
                <div className="flex items-center gap-2">
                  <Building2 className="h-4 w-4 text-indigo-400" />
                  <h3 className="text-sm font-bold tracking-tight text-white">{domain}</h3>
                  <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-400">
                    {domainApps.length} app{domainApps.length === 1 ? '' : 's'}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
                {domainApps.map((app) => (
                  <button
                    key={app.id}
                    onClick={() => onSelectApp(app.id)}
                    className={`group flex flex-col justify-between rounded-xl border p-4 text-left transition ${cardBorder(
                      app
                    )}`}
                  >
                    <div>
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-sm font-bold text-white group-hover:text-indigo-200">{app.name}</span>
                          <EnvBadge env={app.environment} />
                        </div>
                        <ChevronRight className="h-4 w-4 shrink-0 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-slate-300" />
                      </div>

                      <div className="mt-1 text-xs text-slate-400">
                        Team: <span className="text-slate-300">{app.team || 'unassigned'}</span>
                      </div>

                      <div className="mt-3 flex flex-wrap gap-1.5">
                        {(app.runtimes || []).map((r) => (
                          <RuntimeBadge key={r} label={r} />
                        ))}
                      </div>

                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {(app.platforms || []).map((pl) => (
                          <PlatformBadge key={pl} platform={pl} />
                        ))}
                        {app.has_eol && (
                          <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-300">
                            EOL
                          </span>
                        )}
                        {app.has_shadow && <ShadowBadge />}
                        {(app.oldest_artifact_days || 0) >= 365 && <AgeBadge days={app.oldest_artifact_days} />}
                      </div>
                    </div>

                    <div className="mt-4 flex items-center justify-between border-t border-slate-800/70 pt-3">
                      <span className="font-mono text-[11px] text-slate-500">
                        {app.host_count} host · {app.process_count} proc · {app.component_count} libs
                      </span>
                      <VulnCountPills counts={app.vuln_counts} />
                    </div>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
