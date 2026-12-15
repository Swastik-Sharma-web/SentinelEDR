import React, { useState, useEffect } from "react";
import { X, GitFork, ChevronDown, ChevronUp, ShieldCheck, Check, Ban } from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";
import type { AlertRow } from "../types";
import { apiFetch } from "../session";

interface ForensicDrawerProps {
  alert: AlertRow | null;
  onClose: () => void;
  onInspectHierarchy: (chainId: string | null, processGuid: string) => void;
}

const SEV_STYLE: Record<string, string> = {
  CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  HIGH: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  MEDIUM: "bg-violet-500/15 text-violet-300 border-violet-500/30",
  LOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
};

export const ForensicDrawer: React.FC<ForensicDrawerProps> = ({
  alert,
  onClose,
  onInspectHierarchy,
}) => {
  const [showTechnical, setShowTechnical] = useState(false);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);
  const [submittingFeedback, setSubmittingFeedback] = useState(false);

  useEffect(() => {
    setFeedbackMsg(null);
  }, [alert?.id]);

  if (!alert) return null;

  const sendFeedback = async (label: "malicious" | "benign") => {
    setSubmittingFeedback(true);
    try {
      const resp = await apiFetch("/api/v1/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          alert_id: alert.id,
          process_guid: alert.process_guid,
          label,
          threat_score: alert.threat_score,
          features: alert.detection_detail?.features || null,
        }),
      });
      if (resp.ok) {
        const data = await resp.json();
        setFeedbackMsg(
          data.auto_retrained
            ? `Saved & AI retrained (${data.model_version})!`
            : label === "benign"
            ? "Marked as False Alarm — AI will learn from this."
            : "Confirmed as Threat — feedback saved."
        );
      }
    } catch {
      setFeedbackMsg("Could not save feedback.");
    } finally {
      setSubmittingFeedback(false);
    }
  };

  const det = alert.detection_detail;
  const shapData = (det?.top_3_features?.length ? det.top_3_features : alert.shap_top3) || [];
  const hasHierarchy = Boolean(alert.chain_id);

  const entropyVal = det?.features?.cmdline_shannon_entropy;
  const ifScore = det?.if_risk;
  const aeScore = det?.ae_risk;

  const programName = (alert.image || "Unknown Program").split("\\").pop() || "Unknown Program";
  const parentName = (alert.parent_image || "").split("\\").pop();

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
      <div className="w-full max-w-xl bg-[#12111A] border-l border-[#242136] h-full overflow-y-auto p-6 flex flex-col gap-4 shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between border-b border-[#242136] pb-4">
          <div>
            <div className="flex items-center gap-2.5">
              <span
                className={`px-2.5 py-0.5 text-xs font-medium rounded-full border ${
                  SEV_STYLE[alert.severity] || SEV_STYLE.MEDIUM
                }`}
              >
                {alert.severity === "CRITICAL"
                  ? "High Priority"
                  : alert.severity === "HIGH"
                  ? "Elevated"
                  : alert.severity === "MEDIUM"
                  ? "Notice"
                  : "Low"}
              </span>
              <span className="text-xs text-zinc-400">
                Risk Score: <strong className="text-white">{alert.threat_score.toFixed(0)} / 100</strong>
              </span>
            </div>
            <h2 className="text-lg font-semibold text-white mt-2">{programName}</h2>
            <p className="text-xs text-zinc-400 mt-0.5">
              {parentName ? `Started by ${parentName}` : "System activity event"} • Process #{alert.process_id}
            </p>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg bg-[#09090E] border border-[#242136] text-zinc-400 hover:text-white cursor-pointer"
            aria-label="Close details"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Simple Plain-English Summary */}
        <div className="bg-[#09090E] border border-[#242136] rounded-xl p-4 space-y-2.5">
          <div className="text-xs font-medium text-zinc-400">What Happened</div>
          <p className="text-sm text-zinc-100 leading-relaxed">
            {alert.sigma_rules.length > 0
              ? `Flagged for: ${alert.sigma_rules.join(", ")}.`
              : "Unusual behavior detected compared to normal endpoint activity."}
          </p>
          <div className="flex items-center gap-2 pt-1 text-xs text-emerald-400">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>
              Action:{" "}
              {alert.action_taken === "CONTAINED"
                ? "Process terminated automatically"
                : alert.action_taken === "SIMULATED_CONTAINMENT"
                ? "Safely flagged & contained (Dry-Run mode)"
                : alert.action_taken === "ALLOWLIST_PROTECTED"
                ? "Protected by OS allowlist"
                : alert.action_taken || "Monitored"}
            </span>
          </div>
        </div>

        {/* Active Learning Feedback */}
        <div className="bg-[#09090E] border border-[#242136] rounded-xl p-3.5 space-y-2">
          <div className="text-xs text-zinc-400">Was this alert accurate? (Active Learning)</div>
          <div className="grid grid-cols-2 gap-2">
            <button
              onClick={() => sendFeedback("malicious")}
              disabled={submittingFeedback}
              className="flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-rose-200 text-xs font-medium cursor-pointer disabled:opacity-50"
            >
              <Check className="w-3.5 h-3.5" />
              Confirm Threat
            </button>
            <button
              onClick={() => sendFeedback("benign")}
              disabled={submittingFeedback}
              className="flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-200 text-xs font-medium cursor-pointer disabled:opacity-50"
            >
              <Ban className="w-3.5 h-3.5" />
              False Alarm (Teach AI)
            </button>
          </div>
          {feedbackMsg && (
            <div className="text-[11px] text-[#C4B5FD] pt-0.5">{feedbackMsg}</div>
          )}
        </div>

        {/* Process Map Link */}
        {hasHierarchy && (
          <button
            onClick={() => onInspectHierarchy(alert.chain_id || null, alert.process_guid)}
            className="w-full flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold bg-[#7C3AED] hover:bg-[#6D28D9] text-white rounded-lg transition-colors cursor-pointer"
          >
            <GitFork className="w-4 h-4" />
            View in Process Map
          </button>
        )}

        {/* On-Demand Technical Details Toggle */}
        <button
          onClick={() => setShowTechnical((v) => !v)}
          className="w-full flex items-center justify-between px-4 py-2.5 rounded-lg bg-[#09090E] border border-[#242136] hover:border-[#8B5CF6]/50 text-xs font-medium text-zinc-300 transition-colors cursor-pointer"
        >
          <span>{showTechnical ? "Hide Technical Details" : "Show Technical Details"}</span>
          {showTechnical ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>

        {showTechnical && (
          <div className="space-y-4 pt-1">
            <div className="bg-[#09090E] border border-[#242136] rounded-xl p-3.5 space-y-2 text-xs font-mono">
              <div className="text-zinc-400 uppercase text-[11px]">Execution Paths & Command</div>
              <div className="text-zinc-300 break-all">
                <span className="text-zinc-500">Image: </span>
                {alert.image || "—"}
              </div>
              <div className="text-zinc-300 break-all">
                <span className="text-zinc-500">Parent: </span>
                {alert.parent_image || "—"}
              </div>
              <div className="text-zinc-400 break-all">
                <span className="text-zinc-500">GUID: </span>
                {alert.process_guid || "N/A"} | EID {alert.event_id} | {alert.latency_ms.toFixed(2)} ms
              </div>
              <div className="bg-[#12111A] border border-[#242136] rounded p-2.5 text-[11px] text-zinc-200 break-all whitespace-pre-wrap">
                {alert.command_line || "(empty command line)"}
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              <div className="bg-[#09090E] border border-[#242136] rounded-xl p-3">
                <div className="text-[11px] font-mono text-zinc-400">Isolation Forest</div>
                <div className="text-base font-mono font-semibold text-white mt-1">
                  {ifScore !== undefined ? `${ifScore.toFixed(1)}/100` : "—"}
                </div>
              </div>
              <div className="bg-[#09090E] border border-[#242136] rounded-xl p-3">
                <div className="text-[11px] font-mono text-zinc-400">PyTorch AE</div>
                <div className="text-base font-mono font-semibold text-white mt-1">
                  {aeScore !== undefined ? `${aeScore.toFixed(1)}/100` : "—"}
                </div>
              </div>
              <div className="bg-[#09090E] border border-[#242136] rounded-xl p-3">
                <div className="text-[11px] font-mono text-zinc-400">Cmd Entropy</div>
                <div className="text-base font-mono font-semibold text-white mt-1">
                  {entropyVal !== undefined ? `${entropyVal.toFixed(2)}` : "—"}
                </div>
              </div>
            </div>

            {alert.mitre_tags.length > 0 && (
              <div className="bg-[#09090E] border border-[#242136] rounded-xl p-3.5">
                <div className="text-[11px] font-mono text-zinc-400 uppercase mb-2">MITRE ATT&CK Tags</div>
                <div className="flex flex-wrap gap-1.5">
                  {alert.mitre_tags.map((t, i) => (
                    <span
                      key={i}
                      className="px-2 py-0.5 text-[11px] font-mono bg-[#191724] border border-[#242136] text-[#C4B5FD] rounded"
                    >
                      {t.toUpperCase()}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {shapData.length > 0 && (
              <div className="bg-[#09090E] border border-[#242136] rounded-xl p-3.5">
                <div className="text-[11px] font-mono text-zinc-400 uppercase mb-2">
                  Top Contributing Factors (SHAP %)
                </div>
                <div className="h-36 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={shapData} layout="vertical" margin={{ left: 10, right: 16 }}>
                      <XAxis type="number" domain={[0, 100]} stroke="#71717a" fontSize={11} />
                      <YAxis type="category" dataKey="feature" width={175} stroke="#a1a1aa" fontSize={11} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#12111A",
                          border: "1px solid #242136",
                          fontSize: "12px",
                        }}
                      />
                      <Bar dataKey="impact_pct" radius={[0, 4, 4, 0]} isAnimationActive={false}>
                        {shapData.map((_, idx) => (
                          <Cell key={idx} fill={idx === 0 ? "#8B5CF6" : idx === 1 ? "#A78BFA" : "#10B981"} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            )}

            {alert.snapshot && (
              <div className="bg-[#09090E] border border-[#242136] rounded-xl p-3.5">
                <div className="text-[11px] font-mono text-zinc-400 uppercase mb-2">
                  Forensic Snapshot JSON
                </div>
                <pre className="text-[11px] font-mono text-zinc-300 bg-[#12111A] border border-[#242136] rounded p-2.5 overflow-x-auto max-h-48">
                  {JSON.stringify(alert.snapshot, null, 2)}
                </pre>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
