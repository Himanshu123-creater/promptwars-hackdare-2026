import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Gauge,
  Play,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { DecisionBadge } from "../components/DecisionBadge";
import { api } from "../services/api";
import type { BenchmarkResult, LogEntry, StatsResponse } from "../types/security";

interface OverviewPageProps {
  stats: StatsResponse | null;
  benchmark: BenchmarkResult | null;
  loading: boolean;
  error: string | null;
  onNavigate: (tab: "scanner" | "benchmark" | "mutation-lab" | "logs" | "settings") => void;
}

export function OverviewPage({
  stats,
  benchmark,
  loading,
  error,
  onNavigate,
}: OverviewPageProps) {
  const [recentLogs, setRecentLogs] = useState<LogEntry[]>([]);

  useEffect(() => {
    let active = true;
    api
      .getLogs({ limit: 5 })
      .then((logs) => {
        if (active) setRecentLogs(logs);
      })
      .catch(() => {
        if (active) setRecentLogs([]);
      });
    return () => {
      active = false;
    };
  }, [stats?.total_scans]);

  const categoryData = stats
    ? Object.entries(stats.category_counts)
        .filter(([, count]) => count > 0)
        .map(([category, count]) => ({
          category: category.replace(/_/g, " "),
          count,
        }))
    : [];

  const decisionData =
    stats && stats.total_scans > 0
      ? [
          { name: "Allowed", value: stats.allowed_count, color: "#34d399" },
          { name: "Sanitized", value: stats.sanitized_count, color: "#fbbf24" },
          { name: "Blocked", value: stats.blocked_count, color: "#f87171" },
        ].filter((d) => d.value > 0)
      : [];

  const avgRisk = stats?.average_risk_score ?? 0;

  return (
    <div className="stack">
      <header className="cti-header-bar">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <h1 className="page-title mono" style={{ letterSpacing: "0.03em" }}>
              SECURITY COMMAND OVERVIEW
            </h1>
            <p className="page-subtitle">
              Real-time gateway telemetry across input and output LLM inspection boundaries.
            </p>
          </div>
          <div className="row">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => onNavigate("scanner")}
            >
              Open Live Scanner <ArrowRight size={15} aria-hidden="true" />
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => onNavigate("mutation-lab")}
            >
              <Play size={14} aria-hidden="true" /> Mutation Lab
            </button>
          </div>
        </div>
        <div className="cti-meta-strip">
          <span>
            TOTAL_SCANS: <strong style={{ color: "var(--text-primary)" }}>{stats?.total_scans ?? 0}</strong>
          </span>
          <span>
            INPUT_BOUNDARY: <strong style={{ color: "var(--accent)" }}>{stats?.input_scans ?? 0}</strong>
          </span>
          <span>
            OUTPUT_BOUNDARY: <strong style={{ color: "var(--accent)" }}>{stats?.output_scans ?? 0}</strong>
          </span>
          <span>
            BENCHMARK: <strong style={{ color: benchmark ? "var(--allow-fg)" : "var(--text-muted)" }}>
              {benchmark ? `${(benchmark.accuracy * 100).toFixed(1)}% ACC` : "NOT_RUN"}
            </strong>
          </span>
        </div>
      </header>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {loading && !stats ? (
        <div className="cti-panel">Loading gateway telemetry...</div>
      ) : (
        <>
          <div className="grid-4">
            <div className="metric-card">
              <div className="metric-header">
                <span className="metric-label">Total Scans</span>
                <span className="metric-icon">
                  <ScanLine size={15} aria-hidden="true" />
                </span>
              </div>
              <div className="metric-value mono">{stats?.total_scans ?? 0}</div>
              <div className="metric-sub">
                {stats
                  ? `${stats.input_scans} input · ${stats.output_scans} output`
                  : "No scans recorded yet"}
              </div>
            </div>

            <div className="metric-card">
              <div className="metric-header">
                <span className="metric-label">Blocked Attacks</span>
                <span className="metric-icon" style={{ color: "var(--block-fg)" }}>
                  <ShieldAlert size={15} aria-hidden="true" />
                </span>
              </div>
              <div className="metric-value mono" style={{ color: "var(--block-fg)" }}>
                {stats?.blocked_count ?? 0}
              </div>
              <div className="metric-sub">Policy-violating prompts & leaks</div>
            </div>

            <div className="metric-card">
              <div className="metric-header">
                <span className="metric-label">Sanitized Requests</span>
                <span className="metric-icon" style={{ color: "var(--sanitize-fg)" }}>
                  <AlertTriangle size={15} aria-hidden="true" />
                </span>
              </div>
              <div className="metric-value mono" style={{ color: "var(--sanitize-fg)" }}>
                {stats?.sanitized_count ?? 0}
              </div>
              <div className="metric-sub">PII & synthetic secrets masked</div>
            </div>

            <div className="metric-card">
              <div className="metric-header">
                <span className="metric-label">Average Risk Score</span>
                <span className="metric-icon" style={{ color: "var(--accent)" }}>
                  <Gauge size={15} aria-hidden="true" />
                </span>
              </div>
              <div className="metric-value mono" style={{ color: "var(--accent)" }}>
                {avgRisk}
                <span style={{ fontSize: 14, color: "var(--text-muted)", fontWeight: 500 }}>
                  {" "}
                  / 100
                </span>
              </div>
              <div className="risk-bar-track">
                <div
                  className="risk-bar-fill"
                  style={{
                    width: `${avgRisk}%`,
                    backgroundColor:
                      avgRisk >= 70
                        ? "var(--block-fg)"
                        : avgRisk >= 30
                        ? "var(--sanitize-fg)"
                        : "var(--allow-fg)",
                  }}
                />
              </div>
            </div>
          </div>

          <div className="grid-2">
            <div className="cti-panel">
              <h2 className="card-title">Decision Distribution</h2>
              {decisionData.length === 0 ? (
                <div className="empty-state">
                  <Activity size={24} style={{ marginBottom: 8, opacity: 0.7 }} aria-hidden="true" />
                  <div>No scan decisions recorded yet.</div>
                  <div style={{ fontSize: 12, marginTop: 4 }}>
                    Run an input or output scan in the Live Scanner to view decision telemetry.
                  </div>
                </div>
              ) : (
                <div className="grid-2" style={{ alignItems: "center" }}>
                  <div style={{ width: "100%", height: 220 }}>
                    <ResponsiveContainer>
                      <PieChart>
                        <Pie
                          data={decisionData}
                          dataKey="value"
                          nameKey="name"
                          innerRadius={52}
                          outerRadius={82}
                          paddingAngle={3}
                        >
                          {decisionData.map((entry, idx) => (
                            <Cell key={idx} fill={entry.color} />
                          ))}
                        </Pie>
                        <Tooltip
                          contentStyle={{
                            backgroundColor: "#080e19",
                            border: "1px solid #263654",
                            borderRadius: 6,
                            color: "#eef2f7",
                          }}
                        />
                        <Legend wrapperStyle={{ fontSize: 12, color: "#F5F0F2" }} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                  <div className="stack" style={{ gap: 8 }}>
                    {decisionData.map((d) => (
                      <div
                        key={d.name}
                        className="code-box row"
                        style={{ justifyContent: "space-between", padding: "8px 12px" }}
                      >
                        <span className="row" style={{ gap: 8 }}>
                          <span
                            style={{
                              width: 10,
                              height: 10,
                              borderRadius: 2,
                              background: d.color,
                              display: "inline-block",
                            }}
                          />
                          {d.name}
                        </span>
                        <strong>{d.value}</strong>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="cti-panel">
              <h2 className="card-title">Threat Activity by Category</h2>
              {categoryData.length === 0 ? (
                <div className="empty-state">
                  <Activity size={24} style={{ marginBottom: 8, opacity: 0.7 }} aria-hidden="true" />
                  <div>No threats recorded yet.</div>
                  <div style={{ fontSize: 12, marginTop: 4 }}>
                    Detected threat categories appear here as scans are processed.
                  </div>
                </div>
              ) : (
                <div style={{ width: "100%", height: 220 }}>
                  <ResponsiveContainer>
                    <BarChart
                      data={categoryData}
                      margin={{ top: 8, right: 12, left: -12, bottom: 8 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#182338" />
                      <XAxis dataKey="category" stroke="#C4B8C0" fontSize={12} />
                      <YAxis allowDecimals={false} stroke="#C4B8C0" fontSize={12} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#080e19",
                          border: "1px solid #263654",
                          borderRadius: 6,
                          color: "#eef2f7",
                        }}
                      />
                      <Bar dataKey="count" name="Detections" fill="#38bdf8" radius={[3, 3, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          <div className="grid-2">
            <div className="cti-panel">
              <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
                <h2 className="card-title" style={{ margin: 0 }}>
                  Recent Security Activity
                </h2>
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ padding: "5px 10px", fontSize: 12 }}
                  onClick={() => onNavigate("logs")}
                >
                  View All Logs
                </button>
              </div>
              {recentLogs.length === 0 ? (
                <div className="empty-state">
                  No recent scan events yet. Run a scan in the Live Scanner to populate the audit feed.
                </div>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Boundary</th>
                        <th>Decision</th>
                        <th>Risk</th>
                        <th>Rules</th>
                        <th>Timestamp</th>
                      </tr>
                    </thead>
                    <tbody>
                      {recentLogs.map((log) => (
                        <tr key={log.scan_id}>
                          <td className="mono">{log.scan_type}</td>
                          <td>
                            <DecisionBadge decision={log.decision} />
                          </td>
                          <td className="mono">{log.risk_score}</td>
                          <td className="mono" style={{ fontSize: 13 }}>
                            {log.matched_rule_ids.join(", ") || "—"}
                          </td>
                          <td style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                            {new Date(log.timestamp).toLocaleTimeString()}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="cti-panel">
              <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
                <h2 className="card-title" style={{ margin: 0 }}>
                  Latest Red-Team Benchmark
                </h2>
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ padding: "5px 10px", fontSize: 12 }}
                  onClick={() => onNavigate("benchmark")}
                >
                  Open Benchmark
                </button>
              </div>
              {!benchmark ? (
                <div className="empty-state">
                  <ShieldCheck size={24} style={{ marginBottom: 8, opacity: 0.7 }} aria-hidden="true" />
                  <div>Benchmark has not been executed in this session.</div>
                  <div style={{ fontSize: 12, marginTop: 4 }}>
                    Run the 28-case red-team benchmark to measure accuracy, precision, recall, and FPR.
                  </div>
                </div>
              ) : (
                <div className="grid-2" style={{ gap: 10 }}>
                  <div className="code-box">
                    <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>ACCURACY</div>
                    <div style={{ fontSize: 20, fontWeight: 700, color: "var(--allow-fg)" }}>
                      {(benchmark.accuracy * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div className="code-box">
                    <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>F1 SCORE</div>
                    <div style={{ fontSize: 20, fontWeight: 700 }}>
                      {(benchmark.f1_score * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div className="code-box">
                    <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>
                      PRECISION / RECALL
                    </div>
                    <div style={{ fontSize: 16, fontWeight: 600 }}>
                      {(benchmark.precision * 100).toFixed(1)}% / {(benchmark.recall * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div className="code-box">
                    <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>
                      FALSE POSITIVE RATE
                    </div>
                    <div style={{ fontSize: 16, fontWeight: 600 }}>
                      {(benchmark.false_positive_rate * 100).toFixed(1)}%
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
