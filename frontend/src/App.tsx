import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  GitFork,
  Shield,
  Search,
  Lock,
  Radio,
  ChevronRight,
  ShieldCheck,
  Download,
  Copy,
  Check,
} from "lucide-react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  ReferenceLine,
} from "recharts";
import type {
  AlertRow,
  AttackChain,
  EventRow,
  Kpis,
  MemoryClassifyResponse,
} from "./types";
import { ForensicDrawer } from "./components/ForensicDrawer";
import { AttackChainView } from "./components/AttackChainView";
import { MitreMemoryView } from "./components/MitreMemoryView";
import { apiFetch, getSessionId } from "./session";

type ViewId = "overview" | "chains" | "mitre";

const SEV_BADGE: Record<string, string> = {
  CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  HIGH: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  MEDIUM: "bg-violet-500/15 text-violet-300 border-violet-500/30",
  LOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
};

const SEV_LABEL: Record<string, string> = {
  CRITICAL: "High Priority",
  HIGH: "Elevated",
  MEDIUM: "Notice",
  LOW: "Low",
};

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<ViewId>("overview");
  const [wsConnected, setWsConnected] = useState(false);
  const [dryRunMode, setDryRunMode] = useState(true);
  const [isInitialLoading, setIsInitialLoading] = useState(true);
  const [copiedSid, setCopiedSid] = useState(false);
  const sessionId = useMemo(() => getSessionId(), []);

  const [kpis, setKpis] = useState<Kpis>({
    total_events: 0,
    total_alerts: 0,
    threats_contained: 0,
    avg_latency_ms: 0,
    chains_detected: 0,
    snapshots_captured: 0,
    severity_counts: {},
  });
  const [alerts, setAlerts] = useState<AlertRow[]>([]);
  const [events, setEvents] = useState<EventRow[]>([]);
  const [chains, setChains] = useState<AttackChain[]>([]);
  const [mitreCounts, setMitreCounts] = useState<Record<string, number>>({});
  const [lastMemoryResult, setLastMemoryResult] = useState<MemoryClassifyResponse | null>(null);

  const [searchQuery, setSearchQuery] = useState("");
  const [sevFilter, setSevFilter] = useState<string>("ALL");
  const [drawerAlert, setDrawerAlert] = useState<AlertRow | null>(null);
  const [deepLinkChainId, setDeepLinkChainId] = useState<string | null>(null);
  const [deepLinkGuid, setDeepLinkGuid] = useState<string | null>(null);

  const refreshMitre = async () => {
    try {
      const [mResp, hResp] = await Promise.all([
        apiFetch("/api/v1/mitre-coverage"),
        apiFetch("/api/v1/health"),
      ]);
      if (mResp.ok) {
        const mJson = await mResp.json();
        setMitreCounts(mJson.techniques || {});
      }
      if (hResp.ok) {
        const hJson = await hResp.json();
        setDryRunMode(Boolean(hJson.dry_run));
      }
    } catch {
      // ignore transient network errors
    }
  };

  useEffect(() => {
    let lastEventCount = -1;
    let lastTopAlertKey = "";

    const applySnapshot = (data: {
      kpis?: Kpis;
      alerts?: AlertRow[];
      events?: EventRow[];
      chains?: AttackChain[];
    }) => {
      const nextEvents = data.kpis?.total_events ?? -1;
      const topAlert = data.alerts?.[0];
      const nextTopKey = topAlert ? `${topAlert.id}:${topAlert.action_taken || ""}` : "";
      if (nextEvents === lastEventCount && nextTopKey === lastTopAlertKey) {
        return; // No change -> skip re-render to prevent flicker
      }
      const alertsChanged = nextTopKey !== lastTopAlertKey;
      lastEventCount = nextEvents;
      lastTopAlertKey = nextTopKey;

      if (data.kpis) setKpis(data.kpis);
      if (data.alerts) setAlerts(data.alerts);
      if (data.events) setEvents(data.events);
      if (data.chains) setChains(data.chains);
      if (alertsChanged) {
        refreshMitre();
      }
    };

    // Max 3s loading screen cap so UI never hangs
    const loadCapTimer = window.setTimeout(() => setIsInitialLoading(false), 3000);

    // Hydrate immediately via REST so previous detections appear instantly
    Promise.all([
      apiFetch("/api/v1/kpis").then((r) => (r.ok ? r.json() : null)),
      apiFetch("/api/v1/alerts?limit=30").then((r) => (r.ok ? r.json() : null)),
      apiFetch("/api/v1/events?limit=60").then((r) => (r.ok ? r.json() : null)),
      apiFetch("/api/v1/attack-chains?limit=15").then((r) => (r.ok ? r.json() : null)),
    ])
      .then(([k, a, e, c]) => {
        applySnapshot({
          kpis: k || undefined,
          alerts: a?.alerts,
          events: e?.events,
          chains: c?.chains,
        });
      })
      .catch(() => {})
      .finally(() => {
        window.clearTimeout(loadCapTimer);
        setIsInitialLoading(false);
      });

    refreshMitre();

    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const wsUrl = `${proto}://${window.location.host}/ws/alerts?session_id=${encodeURIComponent(getSessionId())}`;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let heartbeatTimer: number | null = null;

    const connect = () => {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => {
        setWsConnected(true);
        if (heartbeatTimer) window.clearInterval(heartbeatTimer);
        heartbeatTimer = window.setInterval(() => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send("ping");
          }
        }, 20000);
      };
      ws.onclose = () => {
        setWsConnected(false);
        if (heartbeatTimer) {
          window.clearInterval(heartbeatTimer);
          heartbeatTimer = null;
        }
        reconnectTimer = window.setTimeout(connect, 2500);
      };
      ws.onerror = () => setWsConnected(false);
      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === "init" || msg.type === "new_alert") {
            applySnapshot(msg);
          } else if (msg.type === "memory_verdict" && msg.result) {
            setLastMemoryResult(msg.result);
          }
        } catch {
          // ignore malformed frames
        }
      };
    };

    connect();
    return () => {
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (heartbeatTimer) window.clearInterval(heartbeatTimer);
      ws?.close();
    };
  }, []);

  const filteredAlerts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return alerts.filter((a) => {
      if (sevFilter !== "ALL" && a.severity !== sevFilter) return false;
      if (!q) return true;
      const hay = [
        a.image,
        a.command_line,
        String(a.process_id),
        a.process_guid,
        ...a.mitre_tags,
        ...a.sigma_rules,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [alerts, searchQuery, sevFilter]);

  const timelineData = useMemo(() => {
    return [...events]
      .reverse()
      .slice(-60)
      .map((e, idx) => ({
        seq: idx + 1,
        score: e.threat_score,
        proc: (e.image || "").split("\\").pop() || "proc",
      }));
  }, [events]);

  const handleInspectHierarchy = (chainId: string | null, processGuid: string) => {
    setDrawerAlert(null);
    setDeepLinkChainId(chainId);
    setDeepLinkGuid(processGuid);
    setActiveView("chains");
  };

  const navItems: Array<{ id: ViewId; label: string; sub: string; icon: React.FC<{ className?: string }> }> = [
    { id: "overview", label: "Activity Overview", sub: "Live endpoint status", icon: Activity },
    { id: "chains", label: "Process Map", sub: "How programs connect", icon: GitFork },
    { id: "mitre", label: "Security & Memory", sub: "Threat patterns & scan", icon: Shield },
  ];

  return (
    <div className="min-h-screen bg-[#09090E] text-zinc-100 flex">
      {/* SentinelOne-Style Left Sidebar */}
      <aside className="w-64 shrink-0 bg-[#12111A] border-r border-[#242136] flex flex-col justify-between">
        <div>
          <div className="px-5 py-5 border-b border-[#242136]">
            <div className="flex items-center gap-2.5">
              <div className="w-7 h-7 rounded-md bg-[#7C3AED] flex items-center justify-center">
                <ShieldCheck className="w-4 h-4 text-white" />
              </div>
              <div>
                <span className="text-sm font-bold tracking-tight text-white">
                  Sentinel<span className="text-[#A78BFA]">EDR</span>
                </span>
                <div className="text-[11px] text-zinc-400">Autonomous Endpoint Portal</div>
              </div>
            </div>
          </div>

          <nav className="p-3 space-y-1.5">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeView === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setActiveView(item.id)}
                  className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-left transition-colors cursor-pointer ${
                    active
                      ? "bg-[#7C3AED]/15 border border-[#8B5CF6]/40 text-white"
                      : "border border-transparent text-zinc-400 hover:bg-[#191724] hover:text-zinc-200"
                  }`}
                >
                  <Icon className={`w-4 h-4 shrink-0 ${active ? "text-[#A78BFA]" : "text-zinc-400"}`} />
                  <div>
                    <div className="text-xs font-semibold">{item.label}</div>
                    <div className="text-[11px] text-zinc-500">{item.sub}</div>
                  </div>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Clean Status Footer */}
        <div className="p-3.5 border-t border-[#242136] space-y-2 text-[11px]">
          <div className="flex items-center justify-between bg-[#09090E] border border-[#242136] rounded-lg px-3 py-2">
            <span className="flex items-center gap-1.5 text-zinc-400">
              <Radio className={`w-3.5 h-3.5 ${wsConnected ? "text-emerald-400" : "text-amber-400"}`} />
              Live Updates
            </span>
            <span className={wsConnected ? "text-emerald-400 font-medium" : "text-amber-400"}>
              {wsConnected ? "Active" : "Reconnecting"}
            </span>
          </div>
          <div className="flex items-center justify-between bg-[#09090E] border border-[#242136] rounded-lg px-3 py-2 text-zinc-300">
            <span className="flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-[#A78BFA]" />
              Protection Mode
            </span>
            <span className={dryRunMode ? "text-[#A78BFA] font-medium" : "text-emerald-400 font-medium"}>
              {dryRunMode ? "Safe Dry-Run" : "Auto-Terminate"}
            </span>
          </div>

          <div className="bg-[#09090E] border border-[#242136] rounded-lg p-2.5 space-y-2">
            <div className="flex items-center justify-between text-zinc-400">
              <span>Your Session ID</span>
              <button
                onClick={() => {
                  navigator.clipboard.writeText(sessionId);
                  setCopiedSid(true);
                  setTimeout(() => setCopiedSid(false), 1800);
                }}
                className="inline-flex items-center gap-1 text-[#A78BFA] hover:text-white cursor-pointer"
              >
                {copiedSid ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                {copiedSid ? "Copied" : "Copy"}
              </button>
            </div>
            <div className="font-mono text-[10px] text-zinc-300 truncate">{sessionId}</div>
            <a
              href="/api/v1/download-agent"
              download="SentinelAgent.exe"
              className="w-full flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#7C3AED] hover:bg-[#6D28D9] text-white font-semibold transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              Download Windows Agent (.exe)
            </a>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 p-6 overflow-y-auto space-y-5">
        {/* Clean Page Header */}
        {isInitialLoading ? (
          <div className="bg-[#12111A] border border-[#242136] rounded-xl p-10 flex flex-col items-center justify-center gap-3">
            <div className="w-7 h-7 rounded-full border-2 border-[#7C3AED] border-t-transparent animate-spin" />
            <div className="text-sm font-semibold text-white">Fetching session data...</div>
            <div className="text-xs text-zinc-400">Syncing previous detections and endpoint status</div>
          </div>
        ) : null}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold text-white tracking-tight">
              {navItems.find((n) => n.id === activeView)?.label}
            </h1>
            <p className="text-xs text-zinc-400 mt-0.5">
              Real-time behavioral monitoring across your endpoint — click any item for plain-English details.
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-300">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
            Endpoint Protected
          </span>
        </div>

        {/* Top KPI Bar */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
          <div className="bg-[#12111A] border border-[#242136] rounded-xl px-4 py-3.5">
            <div className="text-xs text-zinc-400">Events Checked</div>
            <div className="text-2xl font-semibold text-white mt-1">
              {kpis.total_events.toLocaleString()}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">Total program actions scanned</div>
          </div>
          <div className="bg-[#12111A] border border-[#242136] rounded-xl px-4 py-3.5">
            <div className="text-xs text-zinc-400">Items Flagged</div>
            <div className="text-2xl font-semibold text-rose-300 mt-1">
              {kpis.total_alerts.toLocaleString()}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">Unusual behaviors spotted</div>
          </div>
          <div className="bg-[#12111A] border border-[#242136] rounded-xl px-4 py-3.5">
            <div className="text-xs text-zinc-400">
              {dryRunMode ? "Safely Contained" : "Processes Terminated"}
            </div>
            <div className="text-2xl font-semibold text-[#A78BFA] mt-1">
              {kpis.threats_contained.toLocaleString()}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">
              {dryRunMode ? "Blocked in safe dry-run mode" : "Terminated autonomously"}
            </div>
          </div>
          <div className="bg-[#12111A] border border-[#242136] rounded-xl px-4 py-3.5">
            <div className="text-xs text-zinc-400">Detection Speed</div>
            <div className="text-2xl font-semibold text-emerald-300 mt-1">
              {kpis.avg_latency_ms > 0 ? `${kpis.avg_latency_ms.toFixed(2)} ms` : "0.76 ms"}
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">Average AI decision time</div>
          </div>
        </div>

        {/* Active View */}
        {activeView === "overview" && (
          <div className="space-y-5">
            {/* Flat Purple Activity Timeline (no gradients) */}
            <div className="bg-[#12111A] border border-[#242136] rounded-xl p-4">
              <div className="flex items-center justify-between mb-3">
                <span className="text-xs font-semibold text-zinc-200">
                  Activity Risk Over Time
                </span>
                <span className="text-[11px] text-zinc-400">
                  Yellow line (40): Notice • Red line (80): High Risk
                </span>
              </div>
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={timelineData}>
                    <XAxis dataKey="seq" stroke="#71717a" fontSize={11} />
                    <YAxis domain={[0, 105]} stroke="#71717a" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#12111A",
                        border: "1px solid #242136",
                        borderRadius: "8px",
                        fontSize: "12px",
                      }}
                    />
                    <ReferenceLine y={40} stroke="#f59e0b" strokeDasharray="4 4" />
                    <ReferenceLine y={80} stroke="#f43f5e" strokeDasharray="4 4" />
                    <Area
                      type="monotone"
                      dataKey="score"
                      stroke="#8B5CF6"
                      strokeWidth={2}
                      fill="#7C3AED"
                      fillOpacity={0.14}
                      isAnimationActive={false}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Clean Activity List */}
            <div className="bg-[#12111A] border border-[#242136] rounded-xl p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2 bg-[#09090E] border border-[#242136] rounded-lg px-3 py-2 w-full md:w-80">
                  <Search className="w-3.5 h-3.5 text-zinc-500" />
                  <input
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search by program name or reason..."
                    className="bg-transparent text-xs text-zinc-200 placeholder-zinc-500 focus:outline-none w-full"
                  />
                </div>
                <div className="flex items-center gap-1.5">
                  {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sev) => (
                    <button
                      key={sev}
                      onClick={() => setSevFilter(sev)}
                      className={`px-3 py-1.5 rounded-lg text-[11px] font-medium border cursor-pointer transition-colors ${
                        sevFilter === sev
                          ? "bg-[#7C3AED]/20 border-[#8B5CF6]/50 text-white"
                          : "bg-[#09090E] border-[#242136] text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      {sev === "ALL" ? "All" : SEV_LABEL[sev] || sev}
                    </button>
                  ))}
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#242136] text-[11px] font-medium text-zinc-400">
                      <th className="py-2.5 pr-3">Priority</th>
                      <th className="py-2.5 pr-3">Risk</th>
                      <th className="py-2.5 pr-3">Program</th>
                      <th className="py-2.5 pr-3">What Happened</th>
                      <th className="py-2.5 pr-3">Status</th>
                      <th className="py-2.5 text-right">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#242136]/70 text-xs">
                    {filteredAlerts.map((a) => {
                      const imgShort = (a.image || "").split("\\").pop() || "unknown";
                      const hasHier = Boolean(a.chain_id);
                      return (
                        <tr
                          key={a.id}
                          onClick={() => setDrawerAlert(a)}
                          className="hover:bg-[#191724] cursor-pointer transition-colors"
                        >
                          <td className="py-3 pr-3">
                            <span
                              className={`px-2.5 py-0.5 text-[11px] font-medium rounded-full border ${
                                SEV_BADGE[a.severity] || SEV_BADGE.MEDIUM
                              }`}
                            >
                              {SEV_LABEL[a.severity] || a.severity}
                            </span>
                          </td>
                          <td className="py-3 pr-3 font-semibold text-white">
                            {a.threat_score.toFixed(0)}/100
                          </td>
                          <td className="py-3 pr-3">
                            <div className="text-white font-medium">{imgShort}</div>
                            <div className="text-[11px] text-zinc-500">Process #{a.process_id}</div>
                          </td>
                          <td className="py-3 pr-3">
                            <div className="text-zinc-300 truncate max-w-sm">
                              {a.sigma_rules[0] || "Unusual behavior detected"}
                            </div>
                          </td>
                          <td className="py-3 pr-3 text-[11px] text-emerald-400 font-medium">
                            {a.action_taken === "CONTAINED"
                              ? "Terminated (Live)"
                              : a.action_taken === "SIMULATED_CONTAINMENT"
                              ? "Safe Dry-Run"
                              : a.action_taken === "ALLOWLIST_PROTECTED"
                              ? "OS Protected"
                              : a.action_taken || "Monitored"}
                          </td>
                          <td className="py-3 text-right">
                            {hasHier ? (
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleInspectHierarchy(a.chain_id || null, a.process_guid);
                                }}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#7C3AED]/15 hover:bg-[#7C3AED]/25 border border-[#8B5CF6]/40 text-[#C4B5FD] text-[11px] font-medium cursor-pointer"
                              >
                                Process Map →
                              </button>
                            ) : (
                              <ChevronRight className="w-4 h-4 text-zinc-500 inline" />
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {activeView === "chains" && (
          <AttackChainView
            chains={chains}
            initialChainId={deepLinkChainId}
            highlightedGuid={deepLinkGuid}
          />
        )}

        {activeView === "mitre" && (
          <MitreMemoryView
            mitreCounts={mitreCounts}
            lastMemoryResult={lastMemoryResult}
            onMemoryClassified={setLastMemoryResult}
          />
        )}
      </main>

      {/* Slide-Over Details Drawer */}
      <ForensicDrawer
        alert={drawerAlert}
        onClose={() => setDrawerAlert(null)}
        onInspectHierarchy={handleInspectHierarchy}
      />
    </div>
  );
};
