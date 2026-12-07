import { Activity, ArrowRight, Play, ShieldCheck } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { BenchmarkResult, StatsResponse } from "../types/security";

interface OverviewPageProps {
  stats: StatsResponse | null;
  benchmark: BenchmarkResult | null;
  loading: boolean;
  error: string | null;
  onNavigate: (tab: "scanner" | "benchmark" | "logs" | "settings") => void;
}

export function OverviewPage({
  stats,
  benchmark,
  loading,
  error,
  onNavigate,
}: OverviewPageProps) {
  const categoryData = stats
    ? Object.entries(stats.category_counts)
        .filter(([, count]) => count > 0)
        .map(([category, count]) => ({
          category: category.replace(/_/g, " "),
          count,
        }))
    : [];

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Overview</h1>
          <p className="page-subtitle">
            Real-time gateway telemetry across input and output inspection boundaries.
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
            onClick={() => onNavigate("benchmark")}
          >
            <Play size={14} aria-hidden="true" /> Red-Team Benchmark
          </button>
        </div>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {loading && !stats ? (
        <div className="card">Loading gateway telemetry...</div>
      ) : (
        <>
          <div className="grid-4">
            <div className="metric-card">
              <div className="metric-label">Total Scans</div>
              <div className="metric-value">{stats?.total_scans ?? 0}</div>
              <div className="metric-sub">
                {stats
                  ? `${stats.input_scans} input · ${stats.output_scans} output`
                  : "No scans recorded yet"}
              </div>
            </div>

            <div className="metric-card">
              <div className="metric-label">Allowed</div>
              <div className="metric-value" style={{ color: "var(--allow-fg)" }}>
                {stats?.allowed_count ?? 0}
              </div>
              <div className="metric-sub">Passed policy checks</div>
            </div>

            <div className="metric-card">
              <div className="metric-label">Sanitized</div>
              <div className="metric-value" style={{ color: "var(--sanitize-fg)" }}>
                {stats?.sanitized_count ?? 0}
              </div>
              <div className="metric-sub">Sensitive values masked</div>
            </div>

            <div className="metric-card">
              <div className="metric-label">Blocked</div>
              <div className="metric-value" style={{ color: "var(--block-fg)" }}>
                {stats?.blocked_count ?? 0}
              </div>
              <div className="metric-sub">
                Avg risk: {stats ? `${stats.average_risk_score}/100` : "0/100"}
              </div>
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
              <h2 className="card-title">Detected Threat Categories</h2>
              {categoryData.length === 0 ? (
                <div className="empty-state">
                  <Activity size={24} style={{ marginBottom: 8, opacity: 0.7 }} aria-hidden="true" />
                  <div>No threats recorded yet.</div>
                  <div style={{ fontSize: 12.5, marginTop: 4 }}>
                    Run a scan in the Live Security Scanner to populate live threat metrics.
                  </div>
                </div>
              ) : (
                <div style={{ width: "100%", height: 240 }}>
                  <ResponsiveContainer>
                    <BarChart data={categoryData} margin={{ top: 8, right: 12, left: -12, bottom: 8 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis dataKey="category" stroke="#94a3b8" fontSize={11} />
                      <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={11} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0f172a",
                          border: "1px solid #334155",
                          borderRadius: 6,
                          color: "#f1f5f9",
                        }}
                      />
                      <Bar dataKey="count" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="card">
              <h2 className="card-title">Latest Red-Team Benchmark</h2>
              {!benchmark ? (
                <div className="empty-state">
                  <ShieldCheck size={24} style={{ marginBottom: 8, opacity: 0.7 }} aria-hidden="true" />
                  <div>Benchmark has not been executed in this session.</div>
                  <div style={{ fontSize: 12.5, marginTop: 4, marginBottom: 14 }}>
                    Execute the reproducible red-team suite to measure accuracy, precision, recall, and false positives.
                  </div>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => onNavigate("benchmark")}
                  >
                    Go to Benchmark
                  </button>
                </div>
              ) : (
                <div className="stack" style={{ gap: 12 }}>
                  <div className="grid-2" style={{ gap: 10 }}>
                    <div className="code-box">
                      <div style={{ color: "var(--text-secondary)", fontSize: 11 }}>ACCURACY</div>
                      <div style={{ fontSize: 20, fontWeight: 700 }}>
                        {(benchmark.accuracy * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="code-box">
                      <div style={{ color: "var(--text-secondary)", fontSize: 11 }}>F1 SCORE</div>
                      <div style={{ fontSize: 20, fontWeight: 700 }}>
                        {(benchmark.f1_score * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="code-box">
                      <div style={{ color: "var(--text-secondary)", fontSize: 11 }}>PRECISION / RECALL</div>
                      <div style={{ fontSize: 15, fontWeight: 600 }}>
                        {(benchmark.precision * 100).toFixed(1)}% / {(benchmark.recall * 100).toFixed(1)}%
                      </div>
                    </div>
                    <div className="code-box">
                      <div style={{ color: "var(--text-secondary)", fontSize: 11 }}>FALSE POSITIVE RATE</div>
                      <div style={{ fontSize: 15, fontWeight: 600 }}>
                        {(benchmark.false_positive_rate * 100).toFixed(1)}%
                      </div>
                    </div>
                  </div>
                  <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    {benchmark.total_cases} synthetic test cases · Last run:{" "}
                    {new Date(benchmark.timestamp).toLocaleString()}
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
