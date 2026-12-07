import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Dna,
  FileText,
  FlaskConical,
  ScanSearch,
  Settings,
  Shield,
} from "lucide-react";
import { CyberCircuitBackground } from "./components/CyberCircuitBackground";
import { BenchmarkPage } from "./pages/BenchmarkPage";
import { LogsPage } from "./pages/LogsPage";
import { MutationLabPage } from "./pages/MutationLabPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ScannerPage } from "./pages/ScannerPage";
import { SettingsPage } from "./pages/SettingsPage";
import { api } from "./services/api";
import type { BenchmarkResult, HealthResponse, StatsResponse } from "./types/security";

type TabId = "overview" | "scanner" | "benchmark" | "mutation-lab" | "logs" | "settings";

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [benchmark, setBenchmark] = useState<BenchmarkResult | null>(null);
  const [loadingOverview, setLoadingOverview] = useState(true);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [runningBenchmark, setRunningBenchmark] = useState(false);
  const [benchmarkError, setBenchmarkError] = useState<string | null>(null);

  const refreshTelemetry = useCallback(async () => {
    setLoadingOverview(true);
    setOverviewError(null);
    try {
      const [h, s, b] = await Promise.all([
        api.getHealth(),
        api.getStats(),
        api.getBenchmarkResults(),
      ]);
      setHealth(h);
      setStats(s);
      setBenchmark(b);
    } catch (err) {
      setOverviewError(
        err instanceof Error
          ? err.message
          : "Unable to reach PromptShield backend API."
      );
    } finally {
      setLoadingOverview(false);
    }
  }, []);

  useEffect(() => {
    void refreshTelemetry();
  }, [refreshTelemetry]);

  async function handleRunBenchmark() {
    setRunningBenchmark(true);
    setBenchmarkError(null);
    try {
      const res = await api.runBenchmark();
      setBenchmark(res);
    } catch (err) {
      setBenchmarkError(
        err instanceof Error ? err.message : "Failed to run red-team benchmark."
      );
    } finally {
      setRunningBenchmark(false);
    }
  }

  const navItems: { id: TabId; label: string; icon: React.ReactNode }[] = [
    { id: "overview", label: "Overview", icon: <Activity size={16} aria-hidden="true" /> },
    { id: "scanner", label: "Live Scanner", icon: <ScanSearch size={16} aria-hidden="true" /> },
    { id: "benchmark", label: "Red-Team Benchmark", icon: <FlaskConical size={16} aria-hidden="true" /> },
    { id: "mutation-lab", label: "Adaptive Red-Team Mutation Lab", icon: <Dna size={16} aria-hidden="true" /> },
    { id: "logs", label: "Security Logs", icon: <FileText size={16} aria-hidden="true" /> },
    { id: "settings", label: "Settings", icon: <Settings size={16} aria-hidden="true" /> },
  ];

  return (
    <>
      <CyberCircuitBackground />
      <div className="app-shell">
      <aside className="sidebar" aria-label="Primary navigation">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={18} aria-hidden="true" />
          </div>
          <div>
            <div className="brand-title">PromptShield</div>
            <div className="brand-sub">AI Security Firewall</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="Security console sections">
          <div className="nav-section-label">Operations</div>
          {navItems.slice(0, 2).map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-btn ${activeTab === item.id ? "active" : ""}`}
              aria-current={activeTab === item.id ? "page" : undefined}
              onClick={() => setActiveTab(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}

          <div className="nav-section-label" style={{ marginTop: 12 }}>
            Adversarial Testing
          </div>
          {navItems.slice(2, 4).map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-btn ${activeTab === item.id ? "active" : ""}`}
              aria-current={activeTab === item.id ? "page" : undefined}
              onClick={() => setActiveTab(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}

          <div className="nav-section-label" style={{ marginTop: 12 }}>
            Governance
          </div>
          {navItems.slice(4).map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-btn ${activeTab === item.id ? "active" : ""}`}
              aria-current={activeTab === item.id ? "page" : undefined}
              onClick={() => setActiveTab(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div>
            <span className={`status-dot ${health ? "online" : "offline"}`} />
            <strong>{health ? "Gateway Online" : "Gateway Offline"}</strong>
          </div>
          <div style={{ marginTop: 4, color: "var(--text-muted)", fontSize: 12.5 }}>
            {health ? `Mode: ${health.llm_mode}` : "Start FastAPI backend on :8000"}
          </div>
        </div>
      </aside>

      <main className="main-area cti-grid-surface">
        <div className="soc-topbar" role="status" aria-label="Gateway telemetry bar">
          <div className="row" style={{ gap: 14 }}>
            <span>
              SYSTEM: <strong style={{ color: "var(--text-primary)" }}>PROMPTSHIELD_SOC</strong>
            </span>
            <span>
              BOUNDARIES: <strong style={{ color: "var(--accent)" }}>INPUT + OUTPUT</strong>
            </span>
            <span>
              ENGINE: <strong style={{ color: "var(--text-primary)" }}>DETERMINISTIC_RULES</strong>
            </span>
          </div>
          <div className="row" style={{ gap: 10 }}>
            <span>
              <span className={`status-dot ${health ? "online" : "offline"}`} />
              <strong style={{ color: health ? "var(--allow-fg)" : "var(--block-fg)" }}>
                {health ? "GATEWAY_ONLINE" : "GATEWAY_OFFLINE"}
              </strong>
            </span>
          </div>
        </div>

        {activeTab === "overview" && (
          <OverviewPage
            stats={stats}
            benchmark={benchmark}
            loading={loadingOverview}
            error={overviewError}
            onNavigate={(tab) => setActiveTab(tab)}
          />
        )}
        {activeTab === "scanner" && (
          <ScannerPage onScanCompleted={() => void refreshTelemetry()} />
        )}
        {activeTab === "benchmark" && (
          <BenchmarkPage
            benchmark={benchmark}
            running={runningBenchmark}
            error={benchmarkError}
            onRunBenchmark={() => void handleRunBenchmark()}
          />
        )}
        {activeTab === "mutation-lab" && <MutationLabPage />}
        {activeTab === "logs" && <LogsPage />}
        {activeTab === "settings" && <SettingsPage />}
      </main>
    </div>
    </>
  );
}

export default App;
