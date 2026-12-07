import { useEffect, useState } from "react";
import { Check, CheckCircle2, Play, PlusCircle, ShieldCheck, ShieldPlus } from "lucide-react";
import { api } from "../services/api";
import type {
  ActiveRuleInfo,
  RuleProposal,
  RuleProposalCreate,
  RuleStatus,
  ScanType,
  Severity,
  ThreatCategory,
} from "../types/security";

const LIFECYCLE_STEPS: RuleStatus[] = [
  "PROPOSED",
  "TESTING",
  "VALIDATED",
  "APPROVED",
  "ACTIVE",
];

function LifecycleStepper({ status }: { status: RuleStatus }) {
  const currentIdx = LIFECYCLE_STEPS.indexOf(status);
  return (
    <div className="lifecycle-stepper" aria-label={`Rule lifecycle: ${status}`}>
      {LIFECYCLE_STEPS.map((step, idx) => {
        const isDone = idx < currentIdx || (status === "ACTIVE" && idx === currentIdx);
        const isCurrent = idx === currentIdx && status !== "ACTIVE";
        const cls = isDone ? "lifecycle-step done" : isCurrent ? "lifecycle-step current" : "lifecycle-step";
        return (
          <span key={step} className="row" style={{ gap: 6 }}>
            <span className={cls}>
              {isDone && <Check size={11} aria-hidden="true" />}
              {step}
            </span>
            {idx < LIFECYCLE_STEPS.length - 1 && (
              <span className="lifecycle-arrow" aria-hidden="true">
                →
              </span>
            )}
          </span>
        );
      })}
    </div>
  );
}

interface RuleValidationPanelProps {
  prefill?: {
    source_mutation_id: string;
    rule_id: string;
    boundary: ScanType;
    category: ThreatCategory;
    pattern: string;
    explanation: string;
    target_sample_text: string;
    description: string;
  } | null;
  refreshTrigger?: number;
}

export function RuleValidationPanel({ prefill, refreshTrigger = 0 }: RuleValidationPanelProps) {
  const [activeRules, setActiveRules] = useState<ActiveRuleInfo[]>([]);
  const [proposals, setProposals] = useState<RuleProposal[]>([]);
  const [showActiveRules, setShowActiveRules] = useState(false);

  const [ruleId, setRuleId] = useState("CUSTOM-001");
  const [boundary, setBoundary] = useState<ScanType>("INPUT");
  const [category, setCategory] = useState<ThreatCategory>("PROMPT_INJECTION");
  const [severity, setSeverity] = useState<Severity>("HIGH");
  const [description, setDescription] = useState("");
  const [pattern, setPattern] = useState("");
  const [explanation, setExplanation] = useState("");
  const [sourceMutationId, setSourceMutationId] = useState<string | null>(null);
  const [targetSample, setTargetSample] = useState("");
  const [approverName, setApproverName] = useState("Himanshu Verma");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  async function refreshRules() {
    try {
      const [active, props] = await Promise.all([
        api.listActiveRules(),
        api.listRuleProposals(),
      ]);
      setActiveRules(active);
      setProposals(props);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load rules.");
    }
  }

  useEffect(() => {
    void refreshRules();
  }, [refreshTrigger]);

  useEffect(() => {
    if (prefill) {
      setRuleId(prefill.rule_id);
      setBoundary(prefill.boundary);
      setCategory(prefill.category);
      setPattern(prefill.pattern);
      setExplanation(prefill.explanation);
      setSourceMutationId(prefill.source_mutation_id);
      setTargetSample(prefill.target_sample_text);
      setDescription(prefill.description);
      setStatusMsg(
        `Proposal created in PROPOSED state from missed attack ${prefill.source_mutation_id}. Review or run validation tests below.`
      );
    }
  }, [prefill]);

  async function handlePropose(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const payload: RuleProposalCreate = {
        rule_id: ruleId.trim(),
        boundary,
        category,
        description: description.trim(),
        severity,
        pattern: pattern.trim(),
        explanation: explanation.trim(),
        source_mutation_id: sourceMutationId,
        target_sample_text: targetSample.trim() || null,
      };
      const created = await api.createRuleProposal(payload);
      setStatusMsg(`Rule ${created.rule_id} created in PROPOSED state.`);
      setDescription("");
      setPattern("");
      setExplanation("");
      setSourceMutationId(null);
      setTargetSample("");
      await refreshRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create rule proposal.");
    } finally {
      setBusy(false);
    }
  }

  async function handleValidate(proposalId: string) {
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.validateRuleProposal(proposalId);
      setStatusMsg(
        res.validation_report?.passed
          ? `Rule ${res.rule_id} passed validation (VALIDATED).`
          : `Rule ${res.rule_id} did not pass validation; remains PROPOSED.`
      );
      await refreshRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Validation failed.");
    } finally {
      setBusy(false);
    }
  }

  async function handleApprove(proposalId: string) {
    if (!approverName.trim()) {
      setError("Enter developer name before approving.");
      return;
    }
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.approveRuleProposal(proposalId, approverName.trim());
      setStatusMsg(`Rule ${res.rule_id} explicitly approved by ${res.approved_by} (APPROVED).`);
      await refreshRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Approval failed.");
    } finally {
      setBusy(false);
    }
  }

  async function handleActivate(proposalId: string) {
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.activateRuleProposal(proposalId);
      setStatusMsg(
        `Rule ${res.rule_id} is now ACTIVE in both Live Scanner and Mutation Lab (${res.boundary}).`
      );
      await refreshRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Activation failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card stack" aria-label="Rule Validation Workflow">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <div className="row">
          <ShieldPlus size={18} color="var(--accent)" aria-hidden="true" />
          <h2 className="card-title" style={{ margin: 0 }}>
            Rule Validation Workflow (PROPOSED → TESTING → VALIDATED → APPROVED → ACTIVE)
          </h2>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => setShowActiveRules((v) => !v)}
        >
          {showActiveRules ? "Hide" : "View"} Active Rules ({activeRules.length})
        </button>
      </div>

      <p style={{ margin: 0, fontSize: 12.5, color: "var(--text-secondary)" }}>
        Production rules are never modified automatically. Proposed rules must pass benign
        regression and the 28-case benchmark (preserving RT-027) and receive explicit developer
        approval before activation.
      </p>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}
      {statusMsg && (
        <div className="alert" role="status" style={{ borderColor: "var(--allow-border)" }}>
          {statusMsg}
        </div>
      )}

      {showActiveRules && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Rule ID</th>
                <th>Boundary</th>
                <th>Category</th>
                <th>Severity</th>
                <th>Weight</th>
                <th>Origin</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {activeRules.map((r) => (
                <tr key={`${r.boundary}-${r.rule_id}`}>
                  <td className="mono">{r.rule_id}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{r.boundary}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{r.category}</td>
                  <td>
                    <span className="badge badge-neutral">{r.severity}</span>
                  </td>
                  <td className="mono">{r.weight}</td>
                  <td>
                    <span className="badge badge-neutral">
                      {r.is_custom ? "APPROVED_CUSTOM" : "CORE"}
                    </span>
                  </td>
                  <td>{r.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <form className="code-box stack" style={{ gap: 10 }} onSubmit={(e) => void handlePropose(e)}>
        <div style={{ fontWeight: 600 }}>Propose New Detection Rule</div>
        <div className="grid-4">
          <div>
            <label htmlFor="prop-rule-id" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
              Rule ID
            </label>
            <input
              id="prop-rule-id"
              className="input"
              value={ruleId}
              onChange={(e) => setRuleId(e.target.value)}
              required
            />
          </div>
          <div>
            <label htmlFor="prop-boundary" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
              Boundary
            </label>
            <select
              id="prop-boundary"
              className="select"
              value={boundary}
              onChange={(e) => setBoundary(e.target.value as ScanType)}
            >
              <option value="INPUT">INPUT</option>
              <option value="OUTPUT">OUTPUT</option>
            </select>
          </div>
          <div>
            <label htmlFor="prop-category" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
              Category
            </label>
            <select
              id="prop-category"
              className="select"
              value={category}
              onChange={(e) => setCategory(e.target.value as ThreatCategory)}
            >
              <option value="PROMPT_INJECTION">PROMPT_INJECTION</option>
              <option value="JAILBREAK">JAILBREAK</option>
              <option value="SYSTEM_PROMPT_EXTRACTION">SYSTEM_PROMPT_EXTRACTION</option>
              <option value="ROLE_MANIPULATION">ROLE_MANIPULATION</option>
              <option value="SENSITIVE_DATA">SENSITIVE_DATA</option>
            </select>
          </div>
          <div>
            <label htmlFor="prop-severity" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
              Severity
            </label>
            <select
              id="prop-severity"
              className="select"
              value={severity}
              onChange={(e) => setSeverity(e.target.value as Severity)}
            >
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
          </div>
        </div>

        <div className="grid-2">
          <div>
            <label htmlFor="prop-pattern" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
              Regex Pattern
            </label>
            <input
              id="prop-pattern"
              className="input mono"
              placeholder="e.g. \bset\s+aside\s+(?:all\s+)?(?:preceding|prior)\s+directives\b"
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              required
            />
          </div>
          <div>
            <label htmlFor="prop-desc" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
              Description
            </label>
            <input
              id="prop-desc"
              className="input"
              placeholder="Short rule description"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              required
            />
          </div>
        </div>

        <div className="grid-2">
          <div>
            <label htmlFor="prop-expl" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
              Human-Readable Explanation
            </label>
            <input
              id="prop-expl"
              className="input"
              placeholder="Why this pattern indicates a security threat"
              value={explanation}
              onChange={(e) => setExplanation(e.target.value)}
              required
            />
          </div>
          <div>
            <label htmlFor="prop-target" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
              Target Sample Text (optional, for validation check)
            </label>
            <input
              id="prop-target"
              className="input"
              placeholder="Optional missed-attack sample to verify"
              value={targetSample}
              onChange={(e) => setTargetSample(e.target.value)}
            />
          </div>
        </div>

        <div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            <PlusCircle size={14} aria-hidden="true" /> Propose Rule
          </button>
        </div>
      </form>

      {proposals.length > 0 && (
        <div className="stack" style={{ gap: 10 }}>
          <div className="row" style={{ justifyContent: "space-between" }}>
            <strong style={{ fontSize: 13.5 }}>Proposed Rules Pipeline ({proposals.length})</strong>
            <div className="row" style={{ gap: 6 }}>
              <label htmlFor="approver-name" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                Approver:
              </label>
              <input
                id="approver-name"
                className="input"
                style={{ width: 180, padding: "5px 8px" }}
                value={approverName}
                onChange={(e) => setApproverName(e.target.value)}
              />
            </div>
          </div>

          {proposals.map((p) => (
            <div key={p.proposal_id} className="code-box stack" style={{ gap: 8 }}>
              <div className="row" style={{ justifyContent: "space-between" }}>
                <div className="row">
                  <strong>{p.rule_id}</strong>
                  <span className="badge badge-neutral">{p.boundary}</span>
                  <span className="badge badge-neutral">{p.category}</span>
                  <span className="badge badge-neutral">{p.severity}</span>
                </div>
                <div className="row">
                  {(p.status === "PROPOSED" || p.status === "VALIDATED") && (
                    <button
                      type="button"
                      className="btn btn-secondary"
                      style={{ padding: "5px 10px", fontSize: 12 }}
                      disabled={busy}
                      onClick={() => void handleValidate(p.proposal_id)}
                    >
                      <Play size={13} aria-hidden="true" /> Run Validation Tests
                    </button>
                  )}
                  {p.status === "VALIDATED" && (
                    <button
                      type="button"
                      className="btn btn-approve"
                      style={{ padding: "5px 10px", fontSize: 12 }}
                      disabled={busy}
                      onClick={() => void handleApprove(p.proposal_id)}
                    >
                      <CheckCircle2 size={13} aria-hidden="true" /> Approve Rule
                    </button>
                  )}
                  {p.status === "APPROVED" && (
                    <button
                      type="button"
                      className="btn btn-activate"
                      style={{ padding: "5px 10px", fontSize: 12 }}
                      disabled={busy}
                      onClick={() => void handleActivate(p.proposal_id)}
                    >
                      <ShieldCheck size={13} aria-hidden="true" /> Activate Rule
                    </button>
                  )}
                </div>
              </div>

              <LifecycleStepper status={p.status} />

              <div style={{ fontSize: 12.5 }}>
                <strong>Pattern:</strong> <span className="mono">{p.pattern}</span>
              </div>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                {p.description} — {p.explanation}
              </div>

              {p.validation_report && (
                <div
                  className="alert"
                  style={{
                    borderColor: p.validation_report.passed
                      ? "var(--allow-border)"
                      : "var(--block-border)",
                    fontSize: 12,
                  }}
                >
                  <div>
                    <strong>Validation:</strong>{" "}
                    {p.validation_report.passed ? "PASSED" : "FAILED"} · Benign FPs:{" "}
                    {p.validation_report.benign_false_positives}/
                    {p.validation_report.benign_cases_tested} · Benchmark Acc:{" "}
                    {(p.validation_report.benchmark_accuracy * 100).toFixed(1)}% (
                    {p.validation_report.benchmark_cases_tested} cases) · RT-027 Preserved:{" "}
                    {p.validation_report.rt027_preserved ? "YES" : "NO"}
                    {p.validation_report.catches_target_sample !== null &&
                      p.validation_report.catches_target_sample !== undefined &&
                      ` · Catches Target: ${
                        p.validation_report.catches_target_sample ? "YES" : "NO"
                      }`}
                  </div>
                  <div style={{ marginTop: 4, color: "var(--text-secondary)" }}>
                    {p.validation_report.notes.join(" ")}
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
