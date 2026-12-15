import React, { useState, useEffect } from "react";
import { Shield, Cpu, Play, CheckCircle2, AlertTriangle, ChevronDown, ChevronUp, RefreshCw } from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";
import type { MemoryClassifyResponse } from "../types";
import { apiFetch } from "../session";

interface MitreMemoryViewProps {
  mitreCounts: Record<string, number>;
  lastMemoryResult: MemoryClassifyResponse | null;
  onMemoryClassified: (res: MemoryClassifyResponse) => void;
}

const TRACKED_PATTERNS = [
  { id: "attack.t1059.001", name: "Encoded PowerShell Commands", code: "T1059.001" },
  { id: "attack.t1566.001", name: "Office App Launching Scripts", code: "T1566.001" },
  { id: "attack.t1105", name: "Remote File Download (Certutil)", code: "T1105" },
  { id: "attack.t1071", name: "Unexpected Network Connection", code: "T1071" },
  { id: "attack.t1055", name: "Cross-Process Memory Injection", code: "T1055" },
];

export const MitreMemoryView: React.FC<MitreMemoryViewProps> = ({
  mitreCounts,
  lastMemoryResult,
  onMemoryClassified,
}) => {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showTech, setShowTech] = useState(false);
  const [alStatus, setAlStatus] = useState<{
    model_version: string;
    total_feedback: number;
    false_alarms_corrected: number;
    threats_confirmed: number;
    pending_retrain: number;
  } | null>(null);
  const [retraining, setRetraining] = useState(false);

  const loadAlStatus = async () => {
    try {
      const r = await apiFetch("/api/v1/active-learning/status");
      if (r.ok) setAlStatus(await r.json());
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadAlStatus();
  }, []);

  const triggerRetrain = async () => {
    setRetraining(true);
    try {
      const r = await apiFetch("/api/v1/active-learning/retrain", { method: "POST" });
      if (r.ok) setAlStatus(await r.json());
    } finally {
      setRetraining(false);
    }
  };

  const runMemoryClassify = async () => {
    setLoading(true);
    setError(null);
    try {
      const resp = await apiFetch("/api/v1/memory-classify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data: MemoryClassifyResponse = await resp.json();
      onMemoryClassified(data);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Classification failed");
    } finally {
      setLoading(false);
    }
  };

  const famData = lastMemoryResult
    ? Object.entries(lastMemoryResult.prediction.family_probabilities).map(([family, prob]) => ({
        family,
        pct: Number((prob * 100).toFixed(2)),
      }))
    : [];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {/* Observed Behavior Categories */}
      <div className="bg-[#12111A] border border-[#242136] rounded-xl p-4 space-y-3">
        <div className="flex items-center justify-between border-b border-[#242136] pb-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <Shield className="w-4 h-4 text-[#A78BFA]" />
            Detected Behavior Categories
          </div>
          <span className="text-xs text-zinc-400">
            Total Hits: {Object.values(mitreCounts).reduce((a, b) => a + b, 0)}
          </span>
        </div>

        <div className="space-y-2">
          {TRACKED_PATTERNS.map((t) => {
            const hits = mitreCounts[t.id] || 0;
            return (
              <div
                key={t.id}
                className="flex items-center justify-between bg-[#09090E] border border-[#242136] rounded-lg px-3.5 py-2.5"
              >
                <div>
                  <div className="text-xs font-medium text-zinc-100">{t.name}</div>
                  <div className="text-[11px] font-mono text-zinc-500 mt-0.5">{t.code}</div>
                </div>
                <span
                  className={`px-2.5 py-0.5 rounded-full text-xs font-medium border ${
                    hits > 0
                      ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
                      : "bg-zinc-800/60 text-zinc-500 border-zinc-700"
                  }`}
                >
                  {hits}
                </span>
              </div>
            );
          })}
        </div>
      </div>

      {/* Memory Snapshot Check */}
      <div className="bg-[#12111A] border border-[#242136] rounded-xl p-4 space-y-3">
        <div className="flex items-center justify-between border-b border-[#242136] pb-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <Cpu className="w-4 h-4 text-emerald-400" />
            Memory Snapshot Inspector
          </div>
          <button
            onClick={runMemoryClassify}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#7C3AED] hover:bg-[#6D28D9] disabled:opacity-50 text-white text-xs font-semibold cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            {loading ? "Checking..." : "Inspect Memory Sample"}
          </button>
        </div>

        {error && (
          <div className="bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs p-2.5 rounded-lg">
            {error}
          </div>
        )}

        {lastMemoryResult ? (
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-2.5">
              <div className="bg-[#09090E] border border-[#242136] rounded-lg p-3">
                <div className="text-[11px] text-zinc-400">Result</div>
                <div className="flex items-center gap-1.5 mt-1 text-sm font-semibold">
                  {lastMemoryResult.prediction.is_malware ? (
                    <>
                      <AlertTriangle className="w-4 h-4 text-rose-400" />
                      <span className="text-rose-300">Suspicious / Malware</span>
                    </>
                  ) : (
                    <>
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      <span className="text-emerald-300">Clean / Benign</span>
                    </>
                  )}
                </div>
              </div>
              <div className="bg-[#09090E] border border-[#242136] rounded-lg p-3">
                <div className="text-[11px] text-zinc-400">Category</div>
                <div className="mt-1 text-sm font-semibold text-[#C4B5FD]">
                  {lastMemoryResult.prediction.predicted_family}
                </div>
              </div>
            </div>

            <div className="bg-[#09090E] border border-[#242136] rounded-lg p-3">
              <div className="text-xs text-zinc-400 mb-2">Confidence Breakdown (%)</div>
              <div className="h-36">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={famData}>
                    <XAxis dataKey="family" stroke="#a1a1aa" fontSize={11} />
                    <YAxis domain={[0, 100]} stroke="#71717a" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#12111A",
                        border: "1px solid #242136",
                        fontSize: "12px",
                      }}
                    />
                    <Bar dataKey="pct" radius={[4, 4, 0, 0]} isAnimationActive={false}>
                      {famData.map((d, i) => (
                        <Cell
                          key={i}
                          fill={
                            d.family === lastMemoryResult.prediction.predicted_family
                              ? "#8B5CF6"
                              : "#3f3f46"
                          }
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <button
              onClick={() => setShowTech((v) => !v)}
              className="w-full flex items-center justify-between px-3 py-2 rounded-lg bg-[#09090E] border border-[#242136] text-xs text-zinc-300 hover:border-[#8B5CF6]/50 cursor-pointer"
            >
              <span>{showTech ? "Hide Technical Details" : "Show Technical Details"}</span>
              {showTech ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
            </button>

            {showTech && (
              <div className="bg-[#09090E] border border-[#242136] rounded-lg p-3 space-y-2 text-xs font-mono">
                <div className="text-zinc-400">
                  AE Reconstruction MSE:{" "}
                  <span className="text-zinc-200">
                    {lastMemoryResult.prediction.ae_reconstruction_error.toFixed(4)}
                  </span>
                </div>
                {lastMemoryResult.ground_truth && (
                  <div className="text-zinc-400">
                    Dataset Label:{" "}
                    <span className="text-zinc-200">
                      {lastMemoryResult.ground_truth.class} ({lastMemoryResult.ground_truth.category})
                    </span>
                  </div>
                )}
                <div className="pt-1 border-t border-[#242136]">
                  <div className="text-zinc-400 mb-1">Top SHAP Memory Features:</div>
                  {lastMemoryResult.prediction.top_3_features.map((f) => (
                    <div key={f.feature} className="flex items-center justify-between text-zinc-300">
                      <span>{f.feature}</span>
                      <span className="text-[#A78BFA]">{f.impact_pct.toFixed(2)}%</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="bg-[#09090E] border border-[#242136] rounded-lg p-8 text-center text-xs text-zinc-400">
            Click &ldquo;Inspect Memory Sample&rdquo; to analyze a memory snapshot.
          </div>
        )}
      </div>

      {/* Active Learning Panel */}
      <div className="lg:col-span-2 bg-[#12111A] border border-[#242136] rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="text-xs font-semibold text-zinc-200">
            AI Active Learning ({alStatus?.model_version || "v1.1"})
          </div>
          <p className="text-xs text-zinc-400 mt-0.5">
            Feedback collected: <strong className="text-white">{alStatus?.total_feedback ?? 0}</strong> • False alarms corrected:{" "}
            <strong className="text-emerald-300">{alStatus?.false_alarms_corrected ?? 0}</strong> • Threats confirmed:{" "}
            <strong className="text-rose-300">{alStatus?.threats_confirmed ?? 0}</strong>
          </p>
        </div>
        <button
          onClick={triggerRetrain}
          disabled={retraining}
          className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#7C3AED] hover:bg-[#6D28D9] disabled:opacity-50 text-white text-xs font-semibold cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${retraining ? "animate-spin" : ""}`} />
          {retraining ? "Retraining AI..." : "Retrain AI Now"}
        </button>
      </div>
    </div>
  );
};
