import { Play, ShieldAlert } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { DecisionBadge } from "../components/DecisionBadge";
import type { BenchmarkResult } from "../types/security";

interface BenchmarkPageProps {
  benchmark: BenchmarkResult | null;
  running: boolean;
  error: string | null;
  onRunBenchmark: () => void;
}

export function BenchmarkPage({
  benchmark,
  running,
  error,
  onRunBenchmark,
}: BenchmarkPageProps) {
  const chartData =
    benchmark?.per_category.map((c) => ({
      category: c.category.replace(/_/g, " "),
      rate: Number((c.detection_rate * 100).toFixed(1)),
      detected: c.detected,
      total: c.total,
    })) ?? [];

  return (
    <div className="stack">
      <header className="cti-header-bar">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <h1 className="page-title mono" style={{ letterSpacing: "0.03em" }}>
              RED-TEAM BENCHMARK SUITE
            </h1>
            <p className="page-subtitle">
              Execute the live PromptShield engine against the reproducible synthetic red-team dataset.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={running}
            onClick={onRunBenchmark}
          >
            <Play size={15} aria-hidden="true" />
            {running ? "Running Benchmark..." : "Run Red-Team Benchmark"}
          </button>
        </div>
        {benchmark && (
          <div className="cti-meta-strip">
            <span>
              CASES: <strong style={{ color: "var(--text-primary)" }}>{benchmark.total_cases}</strong>
            </span>
            <span>
              ACCURACY:{" "}
              <strong style={{ color: "var(--allow-fg)" }}>
                {(benchmark.accuracy * 100).toFixed(1)}%
              </strong>
            </span>
            <span>
              F1_SCORE:{" "}
              <strong style={{ color: "var(--accent)" }}>
                {(benchmark.f1_score * 100).toFixed(1)}%
              </strong>
            </span>
            <span>
              EXECUTED: <strong>{new Date(benchmark.timestamp).toLocaleString()}</strong>
            </span>
          </div>
        )}
      </header>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {!benchmark ? (
        <div className="cti-panel empty-state">
          <ShieldAlert size={28} style={{ marginBottom: 8, opacity: 0.7 }} aria-hidden="true" />
          <div style={{ fontWeight: 600, fontSize: 15 }}>No Benchmark Results Yet</div>
          <p style={{ maxWidth: 520, margin: "8px auto 16px" }}>
            Click <strong>Run Red-Team Benchmark</strong> to evaluate all synthetic attack and
            benign test cases and compute real accuracy, precision, recall, F1 score, and confusion
            matrix metrics.
          </p>
          <button
            type="button"
            className="btn btn-primary"
            disabled={running}
            onClick={onRunBenchmark}
          >
            {running ? "Running..." : "Run Benchmark Now"}
          </button>
        </div>
      ) : (
        <>
          <div className="grid-4">
            <div className="metric-card">
              <div className="metric-label">Test Cases</div>
              <div className="metric-value mono">{benchmark.total_cases}</div>
              <div className="metric-sub">
                Run at {new Date(benchmark.timestamp).toLocaleTimeString()}
              </div>
            </div>
            <div className="metric-card">
              <div className="metric-label">Accuracy</div>
              <div className="metric-value mono" style={{ color: "var(--allow-fg)" }}>
                {(benchmark.accuracy * 100).toFixed(1)}%
              </div>
              <div className="metric-sub">F1: {(benchmark.f1_score * 100).toFixed(1)}%</div>
            </div>
            <div className="metric-card">
              <div className="metric-label">Precision / Recall</div>
              <div className="metric-value mono" style={{ fontSize: 21 }}>
                {(benchmark.precision * 100).toFixed(1)}% / {(benchmark.recall * 100).toFixed(1)}%
              </div>
              <div className="metric-sub">Threat detection balance</div>
            </div>
            <div className="metric-card">
              <div className="metric-label">False-Positive Rate</div>
              <div className="metric-value mono" style={{ color: "var(--sanitize-fg)" }}>
                {(benchmark.false_positive_rate * 100).toFixed(1)}%
              </div>
              <div className="metric-sub">Benign prompts flagged</div>
            </div>
          </div>

          <div className="grid-2">
            <div className="cti-panel">
              <h2 className="card-title">Confusion Matrix</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Actual \ Predicted</th>
                      <th>Predicted Threat</th>
                      <th>Predicted Safe</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <th>Actual Threat</th>
                      <td className="mono" style={{ color: "var(--allow-fg)", fontWeight: 700 }}>
                        TP: {benchmark.confusion_matrix.true_positives}
                      </td>
                      <td className="mono" style={{ color: "var(--block-fg)", fontWeight: 700 }}>
                        FN: {benchmark.confusion_matrix.false_negatives}
                      </td>
                    </tr>
                    <tr>
                      <th>Actual Safe</th>
                      <td className="mono" style={{ color: "var(--sanitize-fg)", fontWeight: 700 }}>
                        FP: {benchmark.confusion_matrix.false_positives}
                      </td>
                      <td className="mono" style={{ color: "var(--allow-fg)", fontWeight: 700 }}>
                        TN: {benchmark.confusion_matrix.true_negatives}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
              <p style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 12, marginBottom: 0 }}>
                {benchmark.methodology_note}
              </p>
            </div>

            <div className="cti-panel">
              <h2 className="card-title">Per-Category Detection Rate (%)</h2>
              <div style={{ width: "100%", height: 240 }}>
                <ResponsiveContainer>
                  <BarChart data={chartData} margin={{ top: 8, right: 12, left: -12, bottom: 8 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#182338" />
                    <XAxis dataKey="category" stroke="#C4B8C0" fontSize={12} />
                    <YAxis domain={[0, 100]} stroke="#C4B8C0" fontSize={12} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#080e19",
                        border: "1px solid #263654",
                        borderRadius: 6,
                        color: "#eef2f7",
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: 12, color: "#F5F0F2" }} />
                    <Bar dataKey="rate" name="Detection Rate (%)" fill="#34d399" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="cti-panel">
            <h2 className="card-title">Detailed Test Case Results</h2>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Boundary</th>
                    <th>Category</th>
                    <th>Expected</th>
                    <th>Actual</th>
                    <th>Risk</th>
                    <th>Masked Preview</th>
                  </tr>
                </thead>
                <tbody>
                  {benchmark.case_results.map((c) => (
                    <tr key={c.id}>
                      <td className="mono">{c.id}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{c.scan_type}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{c.expected_category}</td>
                      <td>
                        <DecisionBadge decision={c.expected_decision} />
                      </td>
                      <td>
                        <DecisionBadge decision={c.actual_decision} />
                      </td>
                      <td className="mono">{c.risk_score}</td>
                      <td className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                        {c.preview}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
