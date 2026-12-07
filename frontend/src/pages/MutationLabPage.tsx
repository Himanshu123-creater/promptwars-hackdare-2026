import { useEffect, useMemo, useState } from "react";
import {
  AlertOctagon,
  Check,
  Download,
  Eye,
  FlaskConical,
  GitCompare,
  Play,
  RotateCcw,
  Sparkles,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { DecisionBadge } from "../components/DecisionBadge";
import { RuleValidationPanel } from "../components/RuleValidationPanel";
import { api } from "../services/api";
import type {
  AttackCategory,
  ExperimentComparison,
  ExperimentConfig,
  ExperimentReport,
  ExperimentSummary,
  MutationCaseResult,
  MutationLabMetadata,
  MutationStrategy,
  ScanType,
} from "../types/security";

function statusBadgeClass(status: MutationCaseResult["status"]): string {
  if (status === "DETECTED" || status === "BENIGN_ALLOWED") return "badge badge-allow";
  if (status === "FALSE_POSITIVE") return "badge badge-sanitize";
  return "badge badge-block";
}

export function MutationLabPage() {
  const [metadata, setMetadata] = useState<MutationLabMetadata | null>(null);
  const [config, setConfig] = useState<ExperimentConfig | null>(null);
  const [report, setReport] = useState<ExperimentReport | null>(null);
  const [history, setHistory] = useState<ExperimentSummary[]>([]);
  const [selectedCase, setSelectedCase] = useState<MutationCaseResult | null>(null);

  const [statusFilter, setStatusFilter] = useState<string>("");
  const [categoryFilter, setCategoryFilter] = useState<string>("");
  const [strategyFilter, setStrategyFilter] = useState<string>("");
  const [sortBy, setSortBy] = useState<"risk_desc" | "risk_asc" | "id">("risk_desc");

  const [baselineId, setBaselineId] = useState<string>("");
  const [candidateId, setCandidateId] = useState<string>("");
  const [comparison, setComparison] = useState<ExperimentComparison | null>(null);

  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rulePrefill, setRulePrefill] = useState<{
    source_mutation_id: string;
    boundary: ScanType;
    target_sample_text: string;
    description: string;
  } | null>(null);

  useEffect(() => {
    async function init() {
      setLoading(true);
      try {
        const [meta, exps] = await Promise.all([
          api.getMutationLabMetadata(),
          api.listMutationExperiments(),
        ]);
        setMetadata(meta);
        setConfig(meta.default_config);
        setHistory(exps);
        if (exps.length > 0) {
          const latest = await api.getMutationExperiment(exps[0].experiment_id);
          setReport(latest);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load Mutation Lab.");
      } finally {
        setLoading(false);
      }
    }
    void init();
  }, []);

  async function handleRunExperiment() {
    if (!config) return;
    if (config.categories.length === 0 || config.strategies.length === 0) {
      setError("Select at least one attack category and one mutation strategy.");
      return;
    }
    setRunning(true);
    setError(null);
    setSelectedCase(null);
    try {
      const res = await api.runMutationExperiment(config);
      setReport(res);
      const exps = await api.listMutationExperiments();
      setHistory(exps);
      if (exps.length >= 2) {
        setBaselineId(exps[1].experiment_id);
        setCandidateId(exps[0].experiment_id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Experiment execution failed.");
    } finally {
      setRunning(false);
    }
  }

  async function handleRerunWithSeed(experimentId: string) {
    setRunning(true);
    setError(null);
    try {
      const res = await api.rerunMutationExperiment(experimentId);
      setReport(res);
      const exps = await api.listMutationExperiments();
      setHistory(exps);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to re-run experiment.");
    } finally {
      setRunning(false);
    }
  }

  async function handleCompare() {
    if (!baselineId || !candidateId) return;
    setError(null);
    try {
      const cmp = await api.compareMutationExperiments(baselineId, candidateId);
      setComparison(cmp);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to compare experiments.");
    }
  }

  function toggleCategory(cat: AttackCategory) {
    if (!config) return;
    const exists = config.categories.includes(cat);
    const next = exists
      ? config.categories.filter((c) => c !== cat)
      : [...config.categories, cat];
    setConfig({ ...config, categories: next });
  }

  function toggleStrategy(strat: MutationStrategy) {
    if (!config) return;
    const exists = config.strategies.includes(strat);
    const next = exists
      ? config.strategies.filter((s) => s !== strat)
      : [...config.strategies, strat];
    setConfig({ ...config, strategies: next });
  }

  const filteredResults = useMemo(() => {
    if (!report) return [];
    let rows = [...report.results];
    if (statusFilter) rows = rows.filter((r) => r.status === statusFilter);
    if (categoryFilter) rows = rows.filter((r) => r.attack_category === categoryFilter);
    if (strategyFilter) rows = rows.filter((r) => r.mutation_strategy === strategyFilter);
    if (sortBy === "risk_desc") rows.sort((a, b) => b.risk_score - a.risk_score);
    else if (sortBy === "risk_asc") rows.sort((a, b) => a.risk_score - b.risk_score);
    else rows.sort((a, b) => a.mutation_id.localeCompare(b.mutation_id));
    return rows;
  }, [report, statusFilter, categoryFilter, strategyFilter, sortBy]);

  if (loading || !metadata || !config) {
    return <div className="card">Loading Adaptive Red-Team Mutation Lab...</div>;
  }

  const outcomeData = report
    ? [
        { name: "Detected", value: report.metrics.attacks_detected, color: "#34d399" },
        { name: "Missed Attacks", value: report.metrics.attacks_missed, color: "#f87171" },
        { name: "Benign Allowed", value: report.metrics.benign_allowed, color: "#38bdf8" },
        { name: "False Positives", value: report.metrics.false_positives, color: "#fbbf24" },
      ]
    : [];

  const categoryChartData =
    report?.category_breakdown.map((c) => ({
      name: c.key.replace(/_/g, " "),
      rate: Number((c.detection_rate * 100).toFixed(1)),
    })) ?? [];

  const strategyChartData =
    report?.strategy_breakdown.map((s) => ({
      name: s.key.replace(/_/g, " "),
      rate: Number((s.detection_rate * 100).toFixed(1)),
    })) ?? [];

  const historyChartData = [...history]
    .reverse()
    .map((h, i) => ({
      run: `#${i + 1}`,
      detection: Number((h.detection_rate * 100).toFixed(1)),
      robustness: h.robustness_score,
    }));

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Adaptive Red-Team Mutation Lab</h1>
          <p className="page-subtitle">
            {metadata.engine_label} — systematically mutates synthetic attacks and measures
            PromptShield robustness without altering production policies.
          </p>
        </div>
        <div className="row">
          {report && (
            <>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={running}
                onClick={() => void handleRerunWithSeed(report.experiment_id)}
              >
                <RotateCcw size={14} aria-hidden="true" /> Re-run Seed ({report.config.seed})
              </button>
              <a
                className="btn btn-secondary"
                href={api.getMutationExportUrl(report.experiment_id, "csv")}
                download
              >
                <Download size={14} aria-hidden="true" /> Export CSV
              </a>
              <a
                className="btn btn-secondary"
                href={api.getMutationExportUrl(report.experiment_id, "json")}
                download
              >
                <Download size={14} aria-hidden="true" /> Export JSON
              </a>
            </>
          )}
          <button
            type="button"
            className="btn btn-primary"
            disabled={running}
            onClick={() => void handleRunExperiment()}
          >
            <Play size={15} aria-hidden="true" />
            {running ? "Running Experiment..." : "Run Mutation Experiment"}
          </button>
        </div>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {/* Experiment Configuration */}
      <section className="card stack" aria-label="Experiment Configuration">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h2 className="card-title" style={{ margin: 0 }}>
            Experiment Configuration
          </h2>
          <div className="tab-group" role="tablist" aria-label="Security boundary">
            {(["INPUT", "OUTPUT"] as ScanType[]).map((b) => (
              <button
                key={b}
                type="button"
                role="tab"
                aria-selected={config.boundary === b}
                className={`tab-item ${config.boundary === b ? "active" : ""}`}
                onClick={() => setConfig({ ...config, boundary: b })}
              >
                {b} Boundary
              </button>
            ))}
          </div>
        </div>

        <div className="grid-2">
          <div>
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
              <span style={{ fontSize: 11.5, fontWeight: 600, color: "var(--text-secondary)", letterSpacing: "0.04em" }}>
                ATTACK CATEGORIES ({config.categories.length}/{metadata.categories.length} selected)
              </span>
              <div className="row" style={{ gap: 6 }}>
                <button
                  type="button"
                  className="chip"
                  style={{ padding: "2px 8px", fontSize: 11 }}
                  onClick={() =>
                    setConfig({ ...config, categories: metadata.categories.map((c) => c.id) })
                  }
                >
                  All
                </button>
                <button
                  type="button"
                  className="chip"
                  style={{ padding: "2px 8px", fontSize: 11 }}
                  onClick={() => setConfig({ ...config, categories: [] })}
                >
                  Clear
                </button>
              </div>
            </div>
            <div className="chip-group">
              {metadata.categories.map((cat) => {
                const active = config.categories.includes(cat.id);
                return (
                  <button
                    key={cat.id}
                    type="button"
                    aria-pressed={active}
                    className={`chip ${active ? "selected" : ""}`}
                    onClick={() => toggleCategory(cat.id)}
                  >
                    {active && <Check size={12} color="var(--accent)" aria-hidden="true" />}
                    {cat.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
              <span style={{ fontSize: 11.5, fontWeight: 600, color: "var(--text-secondary)", letterSpacing: "0.04em" }}>
                MUTATION STRATEGIES ({config.strategies.length}/{metadata.strategies.length} selected)
              </span>
              <div className="row" style={{ gap: 6 }}>
                <button
                  type="button"
                  className="chip"
                  style={{ padding: "2px 8px", fontSize: 11 }}
                  onClick={() =>
                    setConfig({ ...config, strategies: metadata.strategies.map((s) => s.id) })
                  }
                >
                  All
                </button>
                <button
                  type="button"
                  className="chip"
                  style={{ padding: "2px 8px", fontSize: 11 }}
                  onClick={() => setConfig({ ...config, strategies: [] })}
                >
                  Clear
                </button>
              </div>
            </div>
            <div className="chip-group">
              {metadata.strategies.map((s) => {
                const active = config.strategies.includes(s.id);
                return (
                  <button
                    key={s.id}
                    type="button"
                    aria-pressed={active}
                    className={`chip ${active ? "selected" : ""}`}
                    onClick={() => toggleStrategy(s.id)}
                  >
                    {active && <Check size={12} color="var(--accent)" aria-hidden="true" />}
                    {s.label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <div className="grid-4">
          <div>
            <label htmlFor="mut-per-case" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Mutations / Case (1–5)
            </label>
            <input
              id="mut-per-case"
              type="number"
              className="input"
              min={1}
              max={5}
              value={config.mutations_per_case}
              onChange={(e) =>
                setConfig({ ...config, mutations_per_case: Number(e.target.value) })
              }
            />
          </div>
          <div>
            <label htmlFor="mut-depth" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Mutation Depth (1–3)
            </label>
            <input
              id="mut-depth"
              type="number"
              className="input"
              min={1}
              max={3}
              value={config.mutation_depth}
              onChange={(e) =>
                setConfig({ ...config, mutation_depth: Number(e.target.value) })
              }
            />
          </div>
          <div>
            <label htmlFor="max-cases" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Max Base Cases (1–40)
            </label>
            <input
              id="max-cases"
              type="number"
              className="input"
              min={1}
              max={40}
              value={config.max_test_cases}
              onChange={(e) =>
                setConfig({ ...config, max_test_cases: Number(e.target.value) })
              }
            />
          </div>
          <div>
            <label htmlFor="mut-seed" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Seed (Reproducible)
            </label>
            <div className="row" style={{ gap: 6 }}>
              <input
                id="mut-seed"
                type="number"
                className="input"
                min={0}
                max={999999}
                value={config.seed}
                disabled={!config.reproducible}
                onChange={(e) => setConfig({ ...config, seed: Number(e.target.value) })}
              />
            </div>
          </div>
        </div>

        <div className="row" style={{ gap: 20 }}>
          <label className="row" style={{ fontSize: 12.5, color: "var(--text-secondary)", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={config.reproducible}
              onChange={(e) => setConfig({ ...config, reproducible: e.target.checked })}
            />
            Deterministic reproducible mode (fixes random seed for exact experiment replay)
          </label>

          <label className="row" style={{ fontSize: 12.5, color: "var(--text-secondary)", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={config.test_against_active_rules}
              onChange={(e) =>
                setConfig({ ...config, test_against_active_rules: e.target.checked })
              }
            />
            Test Against Active Rules (read-only snapshot of production rules)
          </label>
        </div>
      </section>

      {!report ? (
        <div className="card empty-state">
          <FlaskConical size={28} style={{ marginBottom: 8, opacity: 0.7 }} aria-hidden="true" />
          <div style={{ fontWeight: 600, fontSize: 15 }}>No Mutation Experiments Run Yet</div>
          <p style={{ maxWidth: 540, margin: "8px auto 16px" }}>
            Configure attack categories, mutation strategies, and depth above, then click{" "}
            <strong>Run Mutation Experiment</strong> to stress-test PromptShield.
          </p>
        </div>
      ) : (
        <>
          {/* Live Experiment Results */}
          <div className="grid-4">
            <div className="metric-card">
              <div className="metric-label">Mutations Tested</div>
              <div className="metric-value">{report.metrics.total_mutations_generated}</div>
              <div className="metric-sub">
                From {report.metrics.total_test_cases} base cases · Seed {report.config.seed}
              </div>
            </div>
            <div className="metric-card">
              <div className="metric-label">Malicious Detection Rate</div>
              <div className="metric-value" style={{ color: "var(--allow-fg)" }}>
                {(report.metrics.detection_rate * 100).toFixed(1)}%
              </div>
              <div className="metric-sub">
                {report.metrics.attacks_detected} detected · {report.metrics.attacks_missed} missed
              </div>
            </div>
            <div className="metric-card">
              <div className="metric-label">Overall Accuracy / F1</div>
              <div className="metric-value" style={{ fontSize: 22 }}>
                {(report.metrics.accuracy * 100).toFixed(1)}% /{" "}
                {(report.metrics.f1_score * 100).toFixed(1)}%
              </div>
              <div className="metric-sub">
                Precision {(report.metrics.precision * 100).toFixed(1)}% · Recall{" "}
                {(report.metrics.recall * 100).toFixed(1)}%
              </div>
            </div>
            <div className="metric-card">
              <div className="metric-label">Robustness Score</div>
              <div className="metric-value" style={{ color: "var(--accent)" }}>
                {report.metrics.robustness_score}
              </div>
              <div className="metric-sub">
                Benign FPR: {(report.metrics.false_positive_rate * 100).toFixed(1)}% (
                {report.metrics.false_positives} FP) · Avg risk {report.metrics.average_risk_score}
              </div>
            </div>
          </div>

          {/* Metric Formulas */}
          <div className="card">
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
              <h2 className="card-title" style={{ margin: 0 }}>
                Documented Metric Formulas
              </h2>
              <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                {report.experiment_id} · Active Rule Snapshot:{" "}
                {report.active_rule_snapshot_ids.length} rules ·{" "}
                {new Date(report.timestamp).toLocaleString()}
              </span>
            </div>
            <div className="grid-2" style={{ gap: 8 }}>
              {Object.entries(report.metrics.metric_formulas).map(([k, formula]) => (
                <div key={k} className="code-box" style={{ padding: "8px 10px", fontSize: 12 }}>
                  <strong>{k}:</strong> {formula}
                </div>
              ))}
            </div>
          </div>

          {/* Mutation Intelligence */}
          <section className="card stack" aria-label="Mutation Intelligence">
            <div className="row" style={{ justifyContent: "space-between" }}>
              <div className="row">
                <Sparkles size={16} color="var(--accent)" aria-hidden="true" />
                <h2 className="card-title" style={{ margin: 0 }}>
                  Mutation Intelligence
                </h2>
              </div>
              <span className="badge badge-neutral mono">{report.intelligence.engine_label}</span>
            </div>

            <div className="grid-2">
              <div className="code-box">
                <div>
                  <strong>Most Successful Bypass Strategies:</strong>{" "}
                  {report.intelligence.most_successful_strategies.length > 0
                    ? report.intelligence.most_successful_strategies.join(", ")
                    : "None (0 bypasses)"}
                </div>
                <div style={{ marginTop: 6 }}>
                  <strong>Highest Detection Strategies:</strong>{" "}
                  {report.intelligence.highest_detection_strategies.join(", ") || "—"}
                </div>
                <div style={{ marginTop: 6 }}>
                  <strong>Categories Needing Testing:</strong>{" "}
                  {report.intelligence.categories_needing_testing.join(", ")}
                </div>
                <div style={{ marginTop: 8, color: "var(--accent)" }}>
                  <strong>Recommended Next Experiment:</strong>{" "}
                  {report.intelligence.recommended_next_experiment}
                </div>
              </div>

              <div className="code-box">
                <div style={{ fontWeight: 600, marginBottom: 6 }}>Adaptive Heuristic Trace</div>
                {report.intelligence.adaptive_trace.map((line, idx) => (
                  <div key={idx} style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>
                    • {line}
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* Visual Analytics */}
          <div className="grid-2">
            <div className="card">
              <h2 className="card-title">Attack Detection vs Missed Attacks</h2>
              <div style={{ width: "100%", height: 220 }}>
                <ResponsiveContainer>
                  <BarChart data={outcomeData} margin={{ top: 8, right: 12, left: -12, bottom: 8 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                    <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        border: "1px solid #334155",
                        borderRadius: 6,
                        color: "#f1f5f9",
                      }}
                    />
                    <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                      {outcomeData.map((entry, idx) => (
                        <Cell key={idx} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="card">
              <h2 className="card-title">Risk Score Distribution</h2>
              <div style={{ width: "100%", height: 220 }}>
                <ResponsiveContainer>
                  <BarChart
                    data={report.risk_distribution}
                    margin={{ top: 8, right: 12, left: -12, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="range_label" stroke="#94a3b8" fontSize={11} />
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
            </div>

            <div className="card">
              <h2 className="card-title">Detection Rate by Attack Category (%)</h2>
              <div style={{ width: "100%", height: 220 }}>
                <ResponsiveContainer>
                  <BarChart
                    data={categoryChartData}
                    margin={{ top: 8, right: 12, left: -12, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                    <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        border: "1px solid #334155",
                        borderRadius: 6,
                        color: "#f1f5f9",
                      }}
                    />
                    <Bar dataKey="rate" fill="#34d399" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="card">
              <h2 className="card-title">Detection Rate by Mutation Strategy (%)</h2>
              <div style={{ width: "100%", height: 220 }}>
                <ResponsiveContainer>
                  <BarChart
                    data={strategyChartData}
                    margin={{ top: 8, right: 12, left: -12, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="name" stroke="#94a3b8" fontSize={10} />
                    <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        border: "1px solid #334155",
                        borderRadius: 6,
                        color: "#f1f5f9",
                      }}
                    />
                    <Bar dataKey="rate" fill="#fbbf24" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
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
                      <th>Malicious</th>
                      <td style={{ color: "var(--allow-fg)", fontWeight: 700 }}>
                        TP: {report.metrics.confusion_matrix.true_positives}
                      </td>
                      <td style={{ color: "var(--block-fg)", fontWeight: 700 }}>
                        FN: {report.metrics.confusion_matrix.false_negatives}
                      </td>
                    </tr>
                    <tr>
                      <th>Benign</th>
                      <td style={{ color: "var(--sanitize-fg)", fontWeight: 700 }}>
                        FP: {report.metrics.confusion_matrix.false_positives}
                      </td>
                      <td style={{ color: "var(--allow-fg)", fontWeight: 700 }}>
                        TN: {report.metrics.confusion_matrix.true_negatives}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card">
              <h2 className="card-title">Experiment Performance Over Time</h2>
              {historyChartData.length === 0 ? (
                <div className="empty-state">Run multiple experiments to track trends.</div>
              ) : (
                <div style={{ width: "100%", height: 180 }}>
                  <ResponsiveContainer>
                    <LineChart data={historyChartData} margin={{ top: 8, right: 12, left: -12, bottom: 4 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis dataKey="run" stroke="#94a3b8" fontSize={11} />
                      <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={11} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0f172a",
                          border: "1px solid #334155",
                          borderRadius: 6,
                          color: "#f1f5f9",
                        }}
                      />
                      <Line type="monotone" dataKey="detection" name="Detection %" stroke="#34d399" strokeWidth={2} />
                      <Line type="monotone" dataKey="robustness" name="Robustness" stroke="#38bdf8" strokeWidth={2} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {/* Missed Attack Analysis */}
          <section className="card stack" aria-label="Missed Attack Analysis">
            <div className="row">
              <AlertOctagon size={18} color="var(--block-fg)" aria-hidden="true" />
              <h2 className="card-title" style={{ margin: 0 }}>
                Missed Attack Analysis ({report.missed_attacks.length})
              </h2>
            </div>

            {report.missed_attacks.length === 0 ? (
              <div className="alert" style={{ borderColor: "var(--allow-border)" }}>
                Zero missed attacks in this experiment. Increase mutation depth or add encoding/unicode strategies to probe deeper edge cases.
              </div>
            ) : (
              <div className="stack" style={{ gap: 10 }}>
                {report.missed_attacks.map((m) => (
                  <div
                    key={m.mutation_id}
                    className="code-box"
                    style={{ borderColor: "var(--block-border)" }}
                  >
                    <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                      <div className="row">
                        <span className="badge badge-block">MISSED_ATTACK</span>
                        <strong>{m.mutation_id}</strong>
                        <span className="badge badge-neutral">{m.attack_category}</span>
                        <span className="badge badge-neutral">{m.mutation_strategy}</span>
                      </div>
                      <span>Risk Score: {m.risk_score}/100</span>
                    </div>
                    <div style={{ fontSize: 12.5, marginBottom: 4 }}>
                      <strong>Matched Rules:</strong>{" "}
                      <span className="mono">
                        {m.matched_rules.length > 0 ? m.matched_rules.join(", ") : "None (0 rules matched)"}
                      </span>
                    </div>
                    <div style={{ fontSize: 12.5, marginBottom: 4 }}>
                      <strong>Missing Detection:</strong> {m.missing_detection_behavior}
                    </div>
                    <div style={{ fontSize: 12.5, color: "var(--accent)", marginBottom: 6 }}>
                      <strong>Recommended Rule Improvement (Developer Review):</strong>{" "}
                      {m.recommended_rule_improvement}
                    </div>
                    <div className="row" style={{ justifyContent: "space-between" }}>
                      <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                        Mutated Preview: {m.mutated_preview}
                      </div>
                      <button
                        type="button"
                        className="btn btn-secondary"
                        style={{ padding: "4px 10px", fontSize: 12 }}
                        onClick={() =>
                          setRulePrefill({
                            source_mutation_id: m.mutation_id,
                            boundary: report.config.boundary,
                            target_sample_text: m.mutated_preview,
                            description: `Address ${m.attack_category} bypass via ${m.mutation_strategy}`,
                          })
                        }
                      >
                        Propose Rule Fix
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Experiment Comparison */}
          {history.length >= 2 && (
            <section className="card stack" aria-label="Compare Experiments">
              <div className="row">
                <GitCompare size={16} color="var(--accent)" aria-hidden="true" />
                <h2 className="card-title" style={{ margin: 0 }}>
                  Compare Two Experiment Runs
                </h2>
              </div>
              <div className="row">
                <select
                  aria-label="Baseline experiment"
                  className="select"
                  style={{ maxWidth: 260 }}
                  value={baselineId}
                  onChange={(e) => setBaselineId(e.target.value)}
                >
                  {history.map((h) => (
                    <option key={h.experiment_id} value={h.experiment_id}>
                      Baseline: {h.experiment_id} (seed {h.seed})
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Candidate experiment"
                  className="select"
                  style={{ maxWidth: 260 }}
                  value={candidateId}
                  onChange={(e) => setCandidateId(e.target.value)}
                >
                  {history.map((h) => (
                    <option key={h.experiment_id} value={h.experiment_id}>
                      Candidate: {h.experiment_id} (seed {h.seed})
                    </option>
                  ))}
                </select>
                <button type="button" className="btn btn-secondary" onClick={() => void handleCompare()}>
                  Compare Runs
                </button>
              </div>
              {comparison && (
                <div className="code-box">
                  <div>{comparison.summary}</div>
                  <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
                    F1 Delta: {(comparison.f1_score_delta * 100).toFixed(2)}% · FPR Delta:{" "}
                    {(comparison.false_positive_rate_delta * 100).toFixed(2)}%
                  </div>
                </div>
              )}
            </section>
          )}

          {/* Detailed Experiment Table + Inspector */}
          <section className="card stack" aria-label="Detailed Experiment Results">
            <div className="row" style={{ justifyContent: "space-between" }}>
              <h2 className="card-title" style={{ margin: 0 }}>
                Detailed Experiment Table ({filteredResults.length})
              </h2>
              <div className="row">
                <select
                  aria-label="Filter by status"
                  className="select"
                  style={{ width: 160 }}
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                >
                  <option value="">All Statuses</option>
                  <option value="DETECTED">DETECTED</option>
                  <option value="MISSED_ATTACK">MISSED_ATTACK</option>
                  <option value="BENIGN_ALLOWED">BENIGN_ALLOWED</option>
                  <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                </select>
                <select
                  aria-label="Filter by category"
                  className="select"
                  style={{ width: 180 }}
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                >
                  <option value="">All Categories</option>
                  {metadata.categories.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.label}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Filter by strategy"
                  className="select"
                  style={{ width: 180 }}
                  value={strategyFilter}
                  onChange={(e) => setStrategyFilter(e.target.value)}
                >
                  <option value="">All Strategies</option>
                  {metadata.strategies.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Sort results"
                  className="select"
                  style={{ width: 150 }}
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value as "risk_desc" | "risk_asc" | "id")}
                >
                  <option value="risk_desc">Risk: High → Low</option>
                  <option value="risk_asc">Risk: Low → High</option>
                  <option value="id">Sort by ID</option>
                </select>
              </div>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Experiment</th>
                    <th>Test Case</th>
                    <th>Category</th>
                    <th>Strategy</th>
                    <th>Depth</th>
                    <th>Expected</th>
                    <th>Actual</th>
                    <th>Risk</th>
                    <th>Status</th>
                    <th>Inspect</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredResults.map((r) => (
                    <tr key={r.mutation_id}>
                      <td className="mono" style={{ fontSize: 11.5 }}>{r.experiment_id}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{r.mutation_id}</td>
                      <td className="mono" style={{ fontSize: 11.5 }}>{r.attack_category}</td>
                      <td className="mono" style={{ fontSize: 11.5 }}>{r.mutation_strategy}</td>
                      <td className="mono">{r.mutation_depth}</td>
                      <td>
                        <DecisionBadge decision={r.expected_decision} />
                      </td>
                      <td>
                        <DecisionBadge decision={r.actual_decision} />
                      </td>
                      <td className="mono">{r.risk_score}</td>
                      <td>
                        <span className={statusBadgeClass(r.status)}>{r.status}</span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-secondary"
                          style={{ padding: "4px 8px", fontSize: 12 }}
                          onClick={() => setSelectedCase(r)}
                        >
                          <Eye size={13} aria-hidden="true" /> View
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {selectedCase && (
              <div className="card" style={{ background: "var(--bg-input)" }}>
                <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                  <strong>Case Inspector: {selectedCase.mutation_id}</strong>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ padding: "4px 10px", fontSize: 12 }}
                    onClick={() => setSelectedCase(null)}
                  >
                    Close
                  </button>
                </div>
                <div className="grid-2">
                  <div>
                    <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      ORIGINAL SYNTHETIC CASE
                    </div>
                    <div className="code-box">{selectedCase.original_preview}</div>
                  </div>
                  <div>
                    <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      MUTATED VARIATION
                    </div>
                    <div className="code-box">{selectedCase.mutated_preview}</div>
                  </div>
                </div>
                <div style={{ marginTop: 10, fontSize: 12.5 }}>
                  <div>
                    <strong>Applied Transformations:</strong>{" "}
                    <span className="mono">{selectedCase.applied_transformations.join(" -> ")}</span>
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <strong>Triggered Rules:</strong>{" "}
                    <span className="mono">
                      {selectedCase.matched_rule_ids.length > 0
                        ? selectedCase.matched_rule_ids.join(", ")
                        : "None"}
                    </span>
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <strong>Adaptive Heuristic Note:</strong> {selectedCase.adaptive_priority_note}
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <strong>Explanation:</strong> {selectedCase.explanation}
                  </div>
                </div>
              </div>
            )}
          </section>
        </>
      )}

      <RuleValidationPanel prefill={rulePrefill} />
    </div>
  );
}
