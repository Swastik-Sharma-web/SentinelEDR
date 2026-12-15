import React, { useMemo, useState, useEffect } from "react";
import { GitFork, ChevronDown, ChevronUp } from "lucide-react";
import type { AttackChain, ChainNode } from "../types";

interface AttackChainViewProps {
  chains: AttackChain[];
  initialChainId: string | null;
  highlightedGuid: string | null;
}

interface PositionedNode extends ChainNode {
  x: number;
  y: number;
  layer: number;
}

export const AttackChainView: React.FC<AttackChainViewProps> = ({
  chains,
  initialChainId,
  highlightedGuid,
}) => {
  const [selectedChainId, setSelectedChainId] = useState<string | null>(initialChainId);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(highlightedGuid);
  const [showTech, setShowTech] = useState(false);

  useEffect(() => {
    if (initialChainId) {
      setSelectedChainId(initialChainId);
    } else if (chains.length > 0 && !selectedChainId) {
      setSelectedChainId(chains[0].chain_id);
    }
  }, [initialChainId, chains, selectedChainId]);

  useEffect(() => {
    if (highlightedGuid) {
      setSelectedNodeId(highlightedGuid);
    }
  }, [highlightedGuid]);

  const activeChain = useMemo(() => {
    if (!chains.length) return null;
    return chains.find((c) => c.chain_id === selectedChainId) || chains[0];
  }, [chains, selectedChainId]);

  const { positionedNodes, edges, pathHighlightIds } = useMemo(() => {
    if (!activeChain) {
      return { positionedNodes: [] as PositionedNode[], edges: [], pathHighlightIds: new Set<string>() };
    }
    const nodes = activeChain.graph.nodes || [];
    const edgesList = activeChain.graph.edges || [];

    const childrenMap = new Map<string, string[]>();
    const parentMap = new Map<string, string[]>();
    const inDegree = new Map<string, number>();
    nodes.forEach((n) => {
      childrenMap.set(n.id, []);
      parentMap.set(n.id, []);
      inDegree.set(n.id, 0);
    });
    edgesList.forEach((e) => {
      childrenMap.get(e.source)?.push(e.target);
      parentMap.get(e.target)?.push(e.source);
      inDegree.set(e.target, (inDegree.get(e.target) || 0) + 1);
    });

    const layerMap = new Map<string, number>();
    const queue: string[] = [];
    nodes.forEach((n) => {
      if ((inDegree.get(n.id) || 0) === 0 || n.id === activeChain.root_guid) {
        if (!layerMap.has(n.id)) {
          layerMap.set(n.id, 0);
          queue.push(n.id);
        }
      }
    });
    if (queue.length === 0 && nodes.length > 0) {
      layerMap.set(nodes[0].id, 0);
      queue.push(nodes[0].id);
    }
    while (queue.length > 0) {
      const curr = queue.shift()!;
      const currLayer = layerMap.get(curr) || 0;
      for (const ch of childrenMap.get(curr) || []) {
        if (!layerMap.has(ch)) {
          layerMap.set(ch, currLayer + 1);
          queue.push(ch);
        }
      }
    }
    nodes.forEach((n) => {
      if (!layerMap.has(n.id)) layerMap.set(n.id, 0);
    });

    const byLayer = new Map<number, ChainNode[]>();
    nodes.forEach((n) => {
      const l = layerMap.get(n.id) || 0;
      if (!byLayer.has(l)) byLayer.set(l, []);
      byLayer.get(l)!.push(n);
    });

    const maxLayer = Math.max(1, ...Array.from(byLayer.keys()));
    const svgW = 820;
    const svgH = 420;
    const xPad = 110;
    const yPad = 70;

    const placed: PositionedNode[] = [];
    byLayer.forEach((layerNodes, layerIdx) => {
      const x = maxLayer === 0 ? svgW / 2 : xPad + (layerIdx / maxLayer) * (svgW - xPad * 2);
      const count = layerNodes.length;
      layerNodes.forEach((n, idx) => {
        const y = count === 1 ? svgH / 2 : yPad + (idx / (count - 1)) * (svgH - yPad * 2);
        placed.push({ ...n, x, y, layer: layerIdx });
      });
    });

    const targetId = selectedNodeId || highlightedGuid;
    const hl = new Set<string>();
    if (targetId && nodes.some((n) => n.id === targetId)) {
      hl.add(targetId);
      const upQ = [targetId];
      while (upQ.length) {
        const cur = upQ.shift()!;
        for (const p of parentMap.get(cur) || []) {
          if (!hl.has(p)) {
            hl.add(p);
            upQ.push(p);
          }
        }
      }
      const dnQ = [targetId];
      while (dnQ.length) {
        const cur = dnQ.shift()!;
        for (const c of childrenMap.get(cur) || []) {
          if (!hl.has(c)) {
            hl.add(c);
            dnQ.push(c);
          }
        }
      }
    }

    return { positionedNodes: placed, edges: edgesList, pathHighlightIds: hl };
  }, [activeChain, selectedNodeId, highlightedGuid]);

  const nodeLookup = useMemo(() => {
    const m = new Map<string, PositionedNode>();
    positionedNodes.forEach((n) => m.set(n.id, n));
    return m;
  }, [positionedNodes]);

  const inspectedNode =
    positionedNodes.find((n) => n.id === selectedNodeId) ||
    positionedNodes.find((n) => n.suspicion_score >= 60) ||
    positionedNodes[0] ||
    null;

  if (!activeChain) {
    return (
      <div className="bg-[#12111A] border border-[#242136] rounded-xl p-8 text-center text-sm text-zinc-400">
        No connected process sequences recorded yet.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="bg-[#12111A] border border-[#242136] rounded-xl p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <GitFork className="w-4 h-4 text-[#A78BFA]" />
          <span className="text-xs font-medium text-zinc-300">Process Sequence:</span>
          <select
            value={activeChain.chain_id}
            onChange={(e) => {
              setSelectedChainId(e.target.value);
              setSelectedNodeId(null);
            }}
            className="bg-[#09090E] border border-[#242136] rounded-lg px-3 py-1.5 text-xs text-zinc-100 focus:outline-none focus:border-[#8B5CF6]"
          >
            {chains.map((c) => (
              <option key={c.chain_id} value={c.chain_id}>
                Sequence #{c.id} • Risk {c.risk_score.toFixed(0)}/100 • {c.event_count} steps
              </option>
            ))}
          </select>
        </div>
        <span className="text-xs text-zinc-400">Click any circle to see details about that program</span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 bg-[#12111A] border border-[#242136] rounded-xl p-3">
          <svg viewBox="0 0 820 420" className="w-full h-[420px] bg-[#09090E] rounded-lg border border-[#242136]">
            <defs>
              <marker id="arrow" markerWidth="8" markerHeight="8" refX="26" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#52525b" />
              </marker>
              <marker id="arrow-hl" markerWidth="8" markerHeight="8" refX="26" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#A78BFA" />
              </marker>
            </defs>

            {edges.map((e, i) => {
              const src = nodeLookup.get(e.source);
              const dst = nodeLookup.get(e.target);
              if (!src || !dst) return null;
              const isHighlighted = pathHighlightIds.has(src.id) && pathHighlightIds.has(dst.id);
              return (
                <line
                  key={i}
                  x1={src.x}
                  y1={src.y}
                  x2={dst.x}
                  y2={dst.y}
                  stroke={isHighlighted ? "#A78BFA" : "#3f3f46"}
                  strokeWidth={isHighlighted ? 2.5 : 1.5}
                  markerEnd={isHighlighted ? "url(#arrow-hl)" : "url(#arrow)"}
                />
              );
            })}

            {positionedNodes.map((n) => {
              const img = (n.image || "unknown").split("\\").pop() || "unknown";
              const isSelected = inspectedNode?.id === n.id;
              const isOnPath = pathHighlightIds.has(n.id);
              const fill =
                n.suspicion_score >= 80
                  ? "#e11d48"
                  : n.suspicion_score >= 50
                  ? "#7C3AED"
                  : "#3f3f46";
              const stroke = isSelected ? "#C4B5FD" : isOnPath ? "#A78BFA" : "#a1a1aa";

              return (
                <g key={n.id} onClick={() => setSelectedNodeId(n.id)} className="cursor-pointer">
                  {isSelected && (
                    <circle cx={n.x} cy={n.y} r={27} fill="none" stroke="#A78BFA" strokeWidth={2} strokeDasharray="4 3" />
                  )}
                  <circle cx={n.x} cy={n.y} r={20} fill={fill} stroke={stroke} strokeWidth={2} />
                  <text
                    x={n.x}
                    y={n.y + 4}
                    textAnchor="middle"
                    fill="#ffffff"
                    fontSize="10"
                    fontWeight="600"
                  >
                    {n.suspicion_score.toFixed(0)}
                  </text>
                  <text x={n.x} y={n.y + 34} textAnchor="middle" fill="#e4e4e7" fontSize="11">
                    {img}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <div className="bg-[#12111A] border border-[#242136] rounded-xl p-4 space-y-3">
          <div className="text-xs font-semibold text-zinc-200 border-b border-[#242136] pb-2">
            Selected Program
          </div>
          {inspectedNode ? (
            <div className="space-y-3 text-xs">
              <div>
                <div className="text-zinc-400">Program Name</div>
                <div className="text-white font-semibold text-sm mt-0.5">
                  {(inspectedNode.image || "Unknown").split("\\").pop()}
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="bg-[#09090E] border border-[#242136] p-2.5 rounded-lg">
                  <div className="text-zinc-400 text-[11px]">Risk Score</div>
                  <div className="text-rose-300 font-semibold text-sm mt-0.5">
                    {inspectedNode.suspicion_score.toFixed(0)} / 100
                  </div>
                </div>
                <div className="bg-[#09090E] border border-[#242136] p-2.5 rounded-lg">
                  <div className="text-zinc-400 text-[11px]">Process #</div>
                  <div className="text-white font-semibold text-sm mt-0.5">{inspectedNode.pid}</div>
                </div>
              </div>

              <div>
                <div className="text-zinc-400 mb-1">Summary</div>
                {inspectedNode.sigma_rule_titles.length > 0 ? (
                  <div className="space-y-1">
                    {inspectedNode.sigma_rule_titles.map((r, idx) => (
                      <div
                        key={idx}
                        className="bg-rose-500/10 border border-rose-500/25 text-rose-200 px-2.5 py-1.5 rounded-lg text-xs"
                      >
                        {r}
                      </div>
                    ))}
                  </div>
                ) : (
                  <span className="text-zinc-400">Connected in the same process sequence</span>
                )}
              </div>

              <button
                onClick={() => setShowTech((v) => !v)}
                className="w-full flex items-center justify-between px-3 py-2 rounded-lg bg-[#09090E] border border-[#242136] text-zinc-300 hover:border-[#8B5CF6]/50 cursor-pointer"
              >
                <span>{showTech ? "Hide Technical Details" : "Show Technical Details"}</span>
                {showTech ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
              </button>

              {showTech && (
                <div className="bg-[#09090E] border border-[#242136] rounded-lg p-2.5 space-y-2 font-mono text-[11px]">
                  <div className="text-zinc-300 break-all">
                    <span className="text-zinc-500">Path: </span>
                    {inspectedNode.image || "—"}
                  </div>
                  <div className="text-zinc-300 break-all">
                    <span className="text-zinc-500">GUID: </span>
                    {inspectedNode.id}
                  </div>
                  {inspectedNode.mitre_techniques.length > 0 && (
                    <div className="flex flex-wrap gap-1 pt-1">
                      {inspectedNode.mitre_techniques.map((t) => (
                        <span
                          key={t}
                          className="px-1.5 py-0.5 bg-[#191724] border border-[#242136] text-[#C4B5FD] rounded text-[10px]"
                        >
                          {t.toUpperCase()}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          ) : (
            <div className="text-xs text-zinc-500">Select a node in the graph.</div>
          )}
        </div>
      </div>
    </div>
  );
};
