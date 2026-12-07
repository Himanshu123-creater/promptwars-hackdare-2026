import { useEffect, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import { DecisionBadge } from "../components/DecisionBadge";
import { api } from "../services/api";
import type { Decision, LogEntry, ScanType } from "../types/security";

export function LogsPage() {
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [decision, setDecision] = useState<Decision | "">("");
  const [scanType, setScanType] = useState<ScanType | "">("");
  const [search, setSearch] = useState("");

  async function loadLogs() {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getLogs({ decision, scanType, search });
      setLogs(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load logs.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadLogs();
  }, [decision, scanType]);

  return (
    <div className="stack">
      <header className="cti-header-bar">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <h1 className="page-title mono" style={{ letterSpacing: "0.03em" }}>
              SECURITY AUDIT LOGS
            </h1>
            <p className="page-subtitle">
              Privacy-preserving audit trail. Full sensitive values and raw prompts are never exposed by default.
            </p>
          </div>
          <button type="button" className="btn btn-secondary" onClick={() => void loadLogs()}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
        </div>
        <div className="cti-meta-strip">
          <span>
            VISIBLE_EVENTS: <strong style={{ color: "var(--text-primary)" }}>{logs.length}</strong>
          </span>
          <span>
            PRIVACY_MODE: <strong style={{ color: "var(--allow-fg)" }}>SHA-256_REDACTED</strong>
          </span>
        </div>
      </header>

      <div className="cti-panel row">
        <div style={{ flex: "1 1 240px", position: "relative" }}>
          <label htmlFor="log-search" style={{ position: "absolute", width: 1, height: 1, overflow: "hidden" }}>
            Search logs
          </label>
          <input
            id="log-search"
            className="input"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void loadLogs();
            }}
            placeholder="Search by rule ID, category, or explanation..."
          />
        </div>

        <div style={{ width: 160 }}>
          <label htmlFor="filter-decision" style={{ display: "none" }}>
            Filter by decision
          </label>
          <select
            id="filter-decision"
            className="select"
            value={decision}
            onChange={(e) => setDecision(e.target.value as Decision | "")}
          >
            <option value="">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="SANITIZE">SANITIZE</option>
            <option value="BLOCK">BLOCK</option>
          </select>
        </div>

        <div style={{ width: 150 }}>
          <label htmlFor="filter-boundary" style={{ display: "none" }}>
            Filter by boundary
          </label>
          <select
            id="filter-boundary"
            className="select"
            value={scanType}
            onChange={(e) => setScanType(e.target.value as ScanType | "")}
          >
            <option value="">All Boundaries</option>
            <option value="INPUT">INPUT</option>
            <option value="OUTPUT">OUTPUT</option>
          </select>
        </div>

        <button type="button" className="btn btn-primary" onClick={() => void loadLogs()}>
          <Search size={14} aria-hidden="true" />
          Filter
        </button>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      <div className="cti-panel">
        {loading ? (
          <div>Loading security logs...</div>
        ) : logs.length === 0 ? (
          <div className="empty-state">
            No matching scan logs recorded yet. Run a scan in the Live Security Scanner to generate audit entries.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Boundary</th>
                  <th>Decision</th>
                  <th>Risk</th>
                  <th>Categories</th>
                  <th>Privacy Preview</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((entry) => (
                  <tr key={entry.scan_id}>
                    <td className="mono" style={{ whiteSpace: "nowrap", fontSize: 11.5 }}>
                      {new Date(entry.timestamp).toLocaleString()}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {entry.scan_type}
                    </td>
                    <td>
                      <DecisionBadge decision={entry.decision} />
                    </td>
                    <td className="mono">{entry.risk_score}</td>
                    <td>
                      {entry.detected_categories.length === 0 ? (
                        <span style={{ color: "var(--text-muted)" }}>—</span>
                      ) : (
                        <div className="row" style={{ gap: 4 }}>
                          {entry.detected_categories.map((cat) => (
                            <span key={cat} className="badge badge-neutral mono" style={{ fontSize: 11 }}>
                              {cat}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                      {entry.preview}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
