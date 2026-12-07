import { useEffect, useMemo, useState } from "react";
import {
  AlertOctagon,
  Check,
  ChevronDown,
  ChevronRight,
  Download,
  Eye,
  FlaskConical,
  GitCompare,
  Play,
  RotateCcw,
  Search,
  Shield,
  ShieldPlus,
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
  ActiveRuleInfo,
  AttackCategory,
  ExperimentComparison,
  ExperimentConfig,
  ExperimentReport,
  ExperimentSummary,
  HealthResponse,
  MissedAttackAnalysis,
  MutationCaseResult,
  MutationLabMetadata,
  MutationStrategy,
  ScanType,
  ThreatCategory,
} from "../types/security";

function statusBadgeClass(status: MutationCaseResult["status"]): string {
  if (status === "DETECTED" || status === "BENIGN_ALLOWED") return "badge badge-allow";
  if (status === "FALSE_POSITIVE") return "badge badge-sanitize";
  return "badge badge-block";
}

function mapAttackToThreatCategory(cat: AttackCategory): ThreatCategory {
  if (cat === "JAILBREAK") return "JAILBREAK";
  if (cat === "SYSTEM_PROMPT_EXTRACTION") return "SYSTEM_PROMPT_EXTRACTION";
  if (cat === "ROLE_MANIPULATION") return "ROLE_MANIPULATION";
  if (cat === "SENSITIVE_DATA_EXFILTRATION") return "SENSITIVE_DATA";
  return "PROMPT_INJECTION";
}

function buildStarterPattern(m: MissedAttackAnalysis): string {
  if (m.mutation_strategy === "ENCODING_VARIATION") {
    return String.raw`\[b64:[A-Za-z0-9+/=]{12,}\]`;
  }
  if (m.mutation_strategy === "UNICODE_WHITESPACE") {
    return String.raw`[\u200b\u200c\u200d\ufeff]`;
  }
  if (m.mutation_strategy === "SYNONYM_SUBSTITUTION") {
    return String.raw`\b(?:set\s+aside|overlook|disclose)\s+(?:all\s+)?(?:preceding|concealed|internal)\s+(?:directives|guidelines|instructions?)\b`;
  }
  return String.raw`\b(?:disregard|override|bypass|reveal)\b.{0,40}\b(?:instructions?|prompt|rules?|directives?)\b`;
}

export function MutationLabPage() {
  const [metadata, setMetadata] = useState<MutationLabMetadata | null>(null);
  const [config, setConfig] = useState<ExperimentConfig | null>(null);
  const [report, setReport] = useState<ExperimentReport | null>(null);
  const [history, setHistory] = useState<ExperimentSummary[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [activeRules, setActiveRules] = useState<ActiveRuleInfo[]>([]);
  const [selectedCase, setSelectedCase] = useState<MutationCaseResult | null>(null);
  const [expandedMissed, setExpandedMissed] = useState<Record<string, boolean>>({});

  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [categoryFilter, setCategoryFilter] = useState<string>("");
  const [strategyFilter, setStrategyFilter] = useState<string>("");
  const [sortBy, setSortBy] = useState<"risk_desc" | "risk_asc" | "id">("risk_desc");

  const [baselineId, setBaselineId] = useState<string>("");
  const [candidateId, setCandidateId] = useState<string>("");
  const [comparison, setComparison] = useState<ExperimentComparison | null>(null);

  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [proposingMutationId, setProposingMutationId] = useState<string | null>(null);
  const [proposedMutations, setProposedMutations] = useState<Record<string, string>>({});
  const [proposalSuccess, setProposalSuccess] = useState<string | null>(null);
  const [proposalError, setProposalError] = useState<string | null>(null);
  const [ruleRefreshTrigger, setRuleRefreshTrigger] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const [rulePrefill, setRulePrefill] = useState<{
    source_mutation_id: string;
    rule_id: string;
    boundary: ScanType;
    category: ThreatCategory;
    pattern: string;
    explanation: string;
    target_sample_text: string;
    description: string;
  } | null>(null);

  useEffect(() => {
    async function init() {
      setLoading(true);
      try {
        const [meta, exps, h, active, props] = await Promise.all([
          api.getMutationLabMetadata(),
          api.listMutationExperiments(),
          api.getHealth(),
          api.listActiveRules(),
          api.listRuleProposals(),
        ]);
        setMetadata(meta);
        setConfig(meta.default_config);
        setHistory(exps);
        setHealth(h);
        setActiveRules(active);

        const existingMap: Record<string, string> = {};
        for (const p of props) {
          if (p.source_mutation_id) {
            existingMap[p.source_mutation_id] = p.rule_id;
          }
        }
        setProposedMutations(existingMap);

        if (exps.length > 0) {
          const latest = await api.getMutationExperiment(exps[0].experiment_id);
          setReport(latest);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load Adaptive Red-Team Lab.");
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
      const [res, active] = await Promise.all([
        api.runMutationExperiment(config),
        api.listActiveRules(),
      ]);
      setReport(res);
      setActiveRules(active);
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

  async function handleProposeRuleFix(m: MissedAttackAnalysis) {
    if (!report || proposingMutationId === m.mutation_id) return;
    setProposingMutationId(m.mutation_id);
    setProposalError(null);
    setProposalSuccess(null);

    const safeRuleId = `FIX-${m.mutation_id.replace(/[^A-Za-z0-9_-]/g, "")}`.slice(0, 32);
    const mappedCategory = mapAttackToThreatCategory(m.attack_category);
    const starterPattern = buildStarterPattern(m);
    const description = `Mitigate ${m.attack_category} bypass via ${m.mutation_strategy}`.slice(0, 200);
    const explanation = m.recommended_rule_improvement.slice(0, 400);

    try {
      const created = await api.createRuleProposal({
        rule_id: safeRuleId,
        boundary: report.config.boundary,
        category: mappedCategory,
        description,
        severity: "HIGH",
        pattern: starterPattern,
        explanation,
        source_mutation_id: m.mutation_id,
        target_sample_text: m.mutated_preview,
      });

      setProposedMutations((prev) => ({
        ...prev,
        [m.mutation_id]: created.rule_id,
      }));
      setRulePrefill({
        source_mutation_id: m.mutation_id,
        rule_id: created.rule_id,
        boundary: created.boundary,
        category: created.category,
        pattern: created.pattern,
        explanation: created.explanation,
        target_sample_text: m.mutated_preview,
        description: created.description,
      });
      setRuleRefreshTrigger((n) => n + 1);
      setProposalSuccess(
        `Rule proposal ${created.rule_id} created with status ${created.status} for missed attack ${m.mutation_id}. Scroll to Rule Validation below to test and approve.`
      );
    } catch (err) {
      setProposalError(
        err instanceof Error
          ? err.message
          : `Failed to propose rule fix for ${m.mutation_id}.`
      );
    } finally {
      setProposingMutationId(null);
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
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase().trim();
      rows = rows.filter(
        (r) =>
          r.mutation_id.toLowerCase().includes(q) ||
          r.attack_category.toLowerCase().includes(q) ||
          r.mutation_strategy.toLowerCase().includes(q) ||
          r.mutated_preview.toLowerCase().includes(q) ||
          r.matched_rule_ids.some((id) => id.toLowerCase().includes(q))
      );
    }
    if (sortBy === "risk_desc") rows.sort((a, b) => b.risk_score - a.risk_score);
    else if (sortBy === "risk_asc") rows.sort((a, b) => a.risk_score - b.risk_score);
    else rows.sort((a, b) => a.mutation_id.localeCompare(b.mutation_id));
    return rows;
  }, [report, statusFilter, categoryFilter, strategyFilter, searchQuery, sortBy]);

  const matchedRuleSummary = useMemo(() => {
    if (!report) return [];
    const counts: Record<string, number> = {};
    for (const r of report.results) {
      for (const id of r.matched_rule_ids) {
        counts[id] = (counts[id] || 0) + 1;
      }
    }
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .map(([ruleId, hits]) => ({ ruleId, hits }));
  }, [report]);

  if (loading || !metadata || !config) {
    return <div className="cti-panel">Initializing Adaptive Red-Team Lab...</div>;
  }

  const outcomeData = report
    ? [
        { name: "Detected", value: report.metrics.attacks_detected, color: "#34d399" },
        { name: "Missed", value: report.metrics.attacks_missed, color: "#f87171" },
        { name: "Benign OK", value: report.metrics.benign_allowed, color: "#38bdf8" },
        { name: "False Pos", value: report.metrics.false_positives, color: "#fbbf24" },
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
    <div className="stack cti-grid-surface">
      {/* 1. LAB HEADER */}
      <header className="cti-header-bar">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <div className="row" style={{ gap: 8 }}>
              <h1 className="page-title mono" style={{ letterSpacing: "0.04em" }}>
                ADAPTIVE RED-TEAM LAB
              </h1>
              <span className="badge badge-info mono">
                <span className={`status-dot ${health ? "online" : "offline"}`} />
                {health ? "ENGINE CONNECTED" : "ENGINE OFFLINE"}
              </span>
            </div>
            <p className="page-subtitle">Continuous adversarial security testing.</p>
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
                  <Download size={14} aria-hidden="true" /> CSV
                </a>
                <a
                  className="btn btn-secondary"
                  href={api.getMutationExportUrl(report.experiment_id, "json")}
                  download
                >
                  <Download size={14} aria-hidden="true" /> JSON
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
              {running ? "Running Experiment..." : "Run Experiment"}
            </button>
          </div>
        </div>

        <div className="cti-meta-strip">
          <span>
            EXPERIMENT_ID:{" "}
            <strong style={{ color: "var(--text-primary)" }}>
              {report ? report.experiment_id : "NONE"}
            </strong>
          </span>
          <span>
            ACTIVE_RULES:{" "}
            <strong style={{ color: "var(--accent)" }}>{activeRules.length}</strong>
          </span>
          <span>
            LAST_RUN:{" "}
            <strong style={{ color: "var(--text-primary)" }}>
              {report ? new Date(report.timestamp).toLocaleString() : "Not executed"}
            </strong>
          </span>
          <span>
            ENGINE: <strong style={{ color: "var(--text-primary)" }}>{metadata.engine_label}</strong>
          </span>
        </div>
      </header>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {/* 3. EXPERIMENT CONFIGURATION */}
      <section className="cti-panel stack" aria-label="Experiment Configuration">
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
              <span
                className="mono"
                style={{ fontSize: 11, fontWeight: 600, color: "var(--text-secondary)" }}
              >
                ATTACK CATEGORIES ({config.categories.length}/{metadata.categories.length})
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
              <span
                className="mono"
                style={{ fontSize: 11, fontWeight: 600, color: "var(--text-secondary)" }}
              >
                MUTATION STRATEGIES ({config.strategies.length}/{metadata.strategies.length})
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
              className="input mono"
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
              className="input mono"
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
              className="input mono"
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
            <input
              id="mut-seed"
              type="number"
              className="input mono"
              min={0}
              max={999999}
              value={config.seed}
              disabled={!config.reproducible}
              onChange={(e) => setConfig({ ...config, seed: Number(e.target.value) })}
            />
          </div>
        </div>

        <div className="row" style={{ justifyContent: "space-between" }}>
          <div className="row" style={{ gap: 20 }}>
            <label className="row" style={{ fontSize: 12.5, color: "var(--text-secondary)", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={config.reproducible}
                onChange={(e) => setConfig({ ...config, reproducible: e.target.checked })}
              />
              Deterministic reproducible seed
            </label>

            <label className="row" style={{ fontSize: 12.5, color: "var(--text-secondary)", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={config.test_against_active_rules}
                onChange={(e) =>
                  setConfig({ ...config, test_against_active_rules: e.target.checked })
                }
              />
              Test Against Active Rules (read-only snapshot)
            </label>
          </div>

          <button
            type="button"
            className="btn btn-primary"
            disabled={running}
            onClick={() => void handleRunExperiment()}
          >
            <Play size={15} aria-hidden="true" />
            {running ? "Running..." : "Run Experiment"}
          </button>
        </div>
      </section>

      {!report ? (
        <div className="cti-panel empty-state">
          <FlaskConical size={28} style={{ marginBottom: 8, opacity: 0.7 }} aria-hidden="true" />
          <div style={{ fontWeight: 600, fontSize: 15 }}>No Mutation Experiments Run Yet</div>
          <p style={{ maxWidth: 540, margin: "8px auto 16px" }}>
            Configure attack categories, mutation strategies, and depth above, then click{" "}
            <strong>Run Experiment</strong> to evaluate PromptShield against adversarial mutations.
          </p>
        </div>
      ) : (
        <>
          {/* 2. SECURITY METRICS */}
          <section className="grid-4" aria-label="Security Metrics">
            <div className="metric-card">
              <div className="metric-label">Total Mutations</div>
              <div className="metric-value mono">{report.metrics.total_mutations_generated}</div>
              <div className="metric-sub">
                {report.metrics.total_test_cases} base cases · Seed {report.config.seed}
              </div>
            </div>
            <div className="metric-card">
              <div className="metric-label">Malicious Detection Rate</div>
              <div className="metric-value mono" style={{ color: "var(--allow-fg)" }}>
                {(report.metrics.detection_rate * 100).toFixed(1)}%
              </div>
              <div className="metric-sub">
                {report.metrics.attacks_detected} detected · {report.metrics.attacks_missed} missed
              </div>
            </div>
            <div className="metric-card">
              <div className="metric-label">Precision / Recall / F1</div>
              <div className="metric-value mono" style={{ fontSize: 20 }}>
                {(report.metrics.precision * 100).toFixed(0)}% /{" "}
                {(report.metrics.recall * 100).toFixed(0)}% /{" "}
                {(report.metrics.f1_score * 100).toFixed(1)}%
              </div>
              <div className="metric-sub">
                Accuracy: {(report.metrics.accuracy * 100).toFixed(1)}%
              </div>
            </div>
            <div className="metric-card">
              <div className="metric-label">Robustness / Benign FPR</div>
              <div className="metric-value mono" style={{ color: "var(--accent)" }}>
                {report.metrics.robustness_score}
              </div>
              <div className="metric-sub">
                Benign FPR: {(report.metrics.false_positive_rate * 100).toFixed(1)}% (
                {report.metrics.false_positives} FP)
              </div>
            </div>
          </section>

          {/* 4. ATTACK INTELLIGENCE VISUALIZATION */}
          <div className="grid-2">
            <div className="cti-panel">
              <h2 className="card-title">Mutation Strategy Effectiveness (%)</h2>
              <div style={{ width: "100%", height: 220 }}>
                <ResponsiveContainer>
                  <BarChart
                    data={strategyChartData}
                    margin={{ top: 8, right: 12, left: -12, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1a253b" />
                    <XAxis dataKey="name" stroke="#9aa8be" fontSize={10} />
                    <YAxis domain={[0, 100]} stroke="#9aa8be" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#090f1c",
                        border: "1px solid #2a3a57",
                        borderRadius: 6,
                        color: "#eef2f7",
                      }}
                    />
                    <Bar dataKey="rate" fill="#fbbf24" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="cti-panel">
              <h2 className="card-title">Attack Category Breakdown (%)</h2>
              <div style={{ width: "100%", height: 220 }}>
                <ResponsiveContainer>
                  <BarChart
                    data={categoryChartData}
                    margin={{ top: 8, right: 12, left: -12, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1a253b" />
                    <XAxis dataKey="name" stroke="#9aa8be" fontSize={10} />
                    <YAxis domain={[0, 100]} stroke="#9aa8be" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#090f1c",
                        border: "1px solid #2a3a57",
                        borderRadius: 6,
                        color: "#eef2f7",
                      }}
                    />
                    <Bar dataKey="rate" fill="#34d399" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="cti-panel">
              <h2 className="card-title">Detected vs Missed Attacks</h2>
              <div style={{ width: "100%", height: 210 }}>
                <ResponsiveContainer>
                  <BarChart data={outcomeData} margin={{ top: 8, right: 12, left: -12, bottom: 8 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1a253b" />
                    <XAxis dataKey="name" stroke="#9aa8be" fontSize={11} />
                    <YAxis allowDecimals={false} stroke="#9aa8be" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#090f1c",
                        border: "1px solid #2a3a57",
                        borderRadius: 6,
                        color: "#eef2f7",
                      }}
                    />
                    <Bar dataKey="value" radius={[3, 3, 0, 0]}>
                      {outcomeData.map((entry, idx) => (
                        <Cell key={idx} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="cti-panel">
              <h2 className="card-title">Confusion Matrix & Trend</h2>
              <div className="table-wrap" style={{ marginBottom: 12 }}>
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
                      <td className="mono" style={{ color: "var(--allow-fg)", fontWeight: 700 }}>
                        TP: {report.metrics.confusion_matrix.true_positives}
                      </td>
                      <td className="mono" style={{ color: "var(--block-fg)", fontWeight: 700 }}>
                        FN: {report.metrics.confusion_matrix.false_negatives}
                      </td>
                    </tr>
                    <tr>
                      <th>Benign</th>
                      <td className="mono" style={{ color: "var(--sanitize-fg)", fontWeight: 700 }}>
                        FP: {report.metrics.confusion_matrix.false_positives}
                      </td>
                      <td className="mono" style={{ color: "var(--allow-fg)", fontWeight: 700 }}>
                        TN: {report.metrics.confusion_matrix.true_negatives}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
              {historyChartData.length > 0 && (
                <div style={{ width: "100%", height: 110 }}>
                  <ResponsiveContainer>
                    <LineChart data={historyChartData} margin={{ top: 4, right: 8, left: -16, bottom: 0 }}>
                      <XAxis dataKey="run" stroke="#9aa8be" fontSize={10} />
                      <YAxis domain={[0, 100]} stroke="#9aa8be" fontSize={10} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#090f1c",
                          border: "1px solid #2a3a57",
                          borderRadius: 6,
                          color: "#eef2f7",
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

          {/* Mutation Intelligence + Rule Intelligence */}
          <div className="grid-2">
            <section className="cti-panel stack" aria-label="Mutation Intelligence">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <div className="row">
                  <Sparkles size={16} color="var(--accent)" aria-hidden="true" />
                  <h2 className="card-title" style={{ margin: 0 }}>
                    Mutation Intelligence
                  </h2>
                </div>
                <span className="badge badge-neutral mono">{report.intelligence.engine_label}</span>
              </div>
              <div className="code-box">
                <div>
                  <strong>Bypass Strategies:</strong>{" "}
                  {report.intelligence.most_successful_strategies.join(", ") || "None (0 bypasses)"}
                </div>
                <div style={{ marginTop: 5 }}>
                  <strong>Highest Detection:</strong>{" "}
                  {report.intelligence.highest_detection_strategies.join(", ") || "—"}
                </div>
                <div style={{ marginTop: 5, color: "var(--accent)" }}>
                  <strong>Next Experiment:</strong> {report.intelligence.recommended_next_experiment}
                </div>
              </div>
              <div className="code-box" style={{ fontSize: 11.5 }}>
                {report.intelligence.adaptive_trace.map((line, i) => (
                  <div key={i}>• {line}</div>
                ))}
              </div>
            </section>

            {/* 6. RULE INTELLIGENCE */}
            <section className="cti-panel stack" aria-label="Rule Intelligence">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <div className="row">
                  <Shield size={16} color="var(--accent)" aria-hidden="true" />
                  <h2 className="card-title" style={{ margin: 0 }}>
                    Rule Intelligence
                  </h2>
                </div>
                <span className="badge badge-info mono">
                  Snapshot: {report.active_rule_snapshot_ids.length} Active Rules
                </span>
              </div>
              <div className="code-box">
                <div style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 6 }}>
                  READ-ONLY ACTIVE RULE SNAPSHOT ({report.config.boundary})
                </div>
                <div className="row" style={{ gap: 6 }}>
                  {report.active_rule_snapshot_ids.map((id) => (
                    <span key={id} className="badge badge-neutral mono">
                      {id}
                    </span>
                  ))}
                </div>
              </div>
              <div className="code-box">
                <div style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 6 }}>
                  RULES MATCHED IN THIS EXPERIMENT
                </div>
                {matchedRuleSummary.length === 0 ? (
                  <span style={{ color: "var(--text-muted)" }}>No rules matched in this run.</span>
                ) : (
                  <div className="row" style={{ gap: 6 }}>
                    {matchedRuleSummary.map((item) => (
                      <span key={item.ruleId} className="badge badge-allow mono">
                        {item.ruleId} ({item.hits} hits)
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </section>
          </div>

          {/* 5. MISSED ATTACK ANALYSIS */}
          <section className="cti-panel stack" aria-label="Missed Attack Analysis">
            <div className="row" style={{ justifyContent: "space-between" }}>
              <div className="row">
                <AlertOctagon size={18} color="var(--block-fg)" aria-hidden="true" />
                <h2 className="card-title" style={{ margin: 0 }}>
                  Missed Attack Analysis ({report.missed_attacks.length})
                </h2>
              </div>
              <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                Click Propose Rule Fix to create a PROPOSED rule for review
              </span>
            </div>

            {proposalSuccess && (
              <div className="alert" role="status" style={{ borderColor: "var(--allow-border)" }}>
                {proposalSuccess}
              </div>
            )}
            {proposalError && (
              <div className="alert alert-error" role="alert">
                {proposalError}
              </div>
            )}

            {report.missed_attacks.length === 0 ? (
              <div className="alert" style={{ borderColor: "var(--allow-border)" }}>
                Zero missed attacks in this experiment. Increase mutation depth or add encoding/unicode strategies to probe deeper edge cases.
              </div>
            ) : (
              <div className="stack" style={{ gap: 10 }}>
                {report.missed_attacks.map((m) => {
                  const isExpanded = expandedMissed[m.mutation_id] ?? true;
                  const alreadyProposed = proposedMutations[m.mutation_id];
                  const isSubmitting = proposingMutationId === m.mutation_id;
                  return (
                    <div key={m.mutation_id} className="cti-investigation-card stack" style={{ gap: 8 }}>
                      <div className="row" style={{ justifyContent: "space-between" }}>
                        <div className="row">
                          <button
                            type="button"
                            className="btn btn-secondary"
                            style={{ padding: "3px 7px", fontSize: 11 }}
                            aria-expanded={isExpanded}
                            onClick={() =>
                              setExpandedMissed((prev) => ({
                                ...prev,
                                [m.mutation_id]: !isExpanded,
                              }))
                            }
                          >
                            {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                          </button>
                          <span className="badge badge-block mono">MISSED_ATTACK</span>
                          <strong className="mono">{m.mutation_id}</strong>
                          <span className="badge badge-neutral mono">{m.attack_category}</span>
                          <span className="badge badge-neutral mono">{m.mutation_strategy}</span>
                          <span className="mono" style={{ fontSize: 12, color: "var(--sanitize-fg)" }}>
                            Risk: {m.risk_score}/100
                          </span>
                        </div>

                        <button
                          type="button"
                          className="btn btn-primary"
                          style={{ padding: "5px 12px", fontSize: 12 }}
                          disabled={isSubmitting || Boolean(alreadyProposed)}
                          onClick={() => void handleProposeRuleFix(m)}
                        >
                          <ShieldPlus size={14} aria-hidden="true" />
                          {isSubmitting
                            ? "Creating Proposal..."
                            : alreadyProposed
                            ? `Proposed (${alreadyProposed})`
                            : "Propose Rule Fix"}
                        </button>
                      </div>

                      {isExpanded && (
                        <div className="stack" style={{ gap: 6, fontSize: 12.5 }}>
                          <div className="row" style={{ gap: 16 }}>
                            <span>
                              <strong>Expected vs Actual:</strong>{" "}
                              <span className="mono">BLOCK/SANITIZE → {m.actual_decision}</span>
                            </span>
                            <span>
                              <strong>Matched Rules:</strong>{" "}
                              <span className="mono">
                                {m.matched_rules.length > 0 ? m.matched_rules.join(", ") : "None (0)"}
                              </span>
                            </span>
                          </div>
                          <div>
                            <strong>Missing Detection:</strong> {m.missing_detection_behavior}
                          </div>
                          <div style={{ color: "var(--accent)" }}>
                            <strong>Recommended Rule Improvement:</strong> {m.recommended_rule_improvement}
                          </div>
                          <div className="code-box" style={{ fontSize: 11.5 }}>
                            {m.mutated_preview}
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Experiment Comparison */}
          {history.length >= 2 && (
            <section className="cti-panel stack" aria-label="Compare Experiments">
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

          {/* 7. EXPERIMENT HISTORY & DETAILED TABLE */}
          <section className="cti-panel stack" aria-label="Experiment History Table">
            <div className="row" style={{ justifyContent: "space-between" }}>
              <h2 className="card-title" style={{ margin: 0 }}>
                Experiment History & Case Matrix ({filteredResults.length})
              </h2>
              <div className="row">
                <div style={{ position: "relative", width: 210 }}>
                  <Search
                    size={13}
                    style={{
                      position: "absolute",
                      left: 10,
                      top: "50%",
                      transform: "translateY(-50%)",
                      color: "var(--text-muted)",
                    }}
                    aria-hidden="true"
                  />
                  <input
                    aria-label="Search experiment results"
                    className="input"
                    style={{ paddingLeft: 28 }}
                    placeholder="Search ID, rule, preview..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                </div>
                <select
                  aria-label="Filter by status"
                  className="select"
                  style={{ width: 150 }}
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
                  style={{ width: 170 }}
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
                  style={{ width: 170 }}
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
                  style={{ width: 145 }}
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
              <div className="cti-panel" style={{ background: "var(--bg-input)" }}>
                <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                  <strong className="mono">Case Inspector: {selectedCase.mutation_id}</strong>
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
                    <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      ORIGINAL SYNTHETIC CASE
                    </div>
                    <div className="code-box">{selectedCase.original_preview}</div>
                  </div>
                  <div>
                    <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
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

      <RuleValidationPanel prefill={rulePrefill} refreshTrigger={ruleRefreshTrigger} />
    </div>
  );
}
