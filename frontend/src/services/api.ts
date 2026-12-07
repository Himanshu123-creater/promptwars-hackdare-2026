import type {
  BenchmarkResult,
  Decision,
  ExperimentComparison,
  ExperimentConfig,
  ExperimentReport,
  ExperimentSummary,
  HealthResponse,
  LogEntry,
  MutationLabMetadata,
  ScanResponse,
  ScanType,
  SecuritySettings,
  StatsResponse,
} from "../types/security";

const API_BASE = "/api";

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
    },
    ...options,
  });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (typeof errBody?.detail === "string") {
        detail = errBody.detail;
      }
    } catch {
      // ignore non-JSON error bodies
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const api = {
  getHealth: () => request<HealthResponse>("/health"),

  scanInput: (text: string, includeDemoResponse = true) =>
    request<ScanResponse>("/scan/input", {
      method: "POST",
      body: JSON.stringify({ text, include_demo_response: includeDemoResponse }),
    }),

  scanOutput: (text: string) =>
    request<ScanResponse>("/scan/output", {
      method: "POST",
      body: JSON.stringify({ text, include_demo_response: false }),
    }),

  getStats: () => request<StatsResponse>("/stats"),

  getLogs: (params?: { decision?: Decision | ""; scanType?: ScanType | ""; search?: string }) => {
    const query = new URLSearchParams();
    if (params?.decision) query.set("decision", params.decision);
    if (params?.scanType) query.set("scan_type", params.scanType);
    if (params?.search) query.set("search", params.search);
    const qs = query.toString();
    return request<LogEntry[]>(`/logs${qs ? `?${qs}` : ""}`);
  },

  getSettings: () => request<SecuritySettings>("/settings"),

  updateSettings: (patch: Partial<SecuritySettings>) =>
    request<SecuritySettings>("/settings", {
      method: "PUT",
      body: JSON.stringify(patch),
    }),

  resetSettings: () =>
    request<SecuritySettings>("/settings/reset", {
      method: "POST",
    }),

  runBenchmark: () =>
    request<BenchmarkResult>("/benchmark/run", {
      method: "POST",
    }),

  getBenchmarkResults: () => request<BenchmarkResult | null>("/benchmark/results"),

  getMutationLabMetadata: () => request<MutationLabMetadata>("/mutation-lab/metadata"),

  runMutationExperiment: (config: ExperimentConfig) =>
    request<ExperimentReport>("/mutation-lab/experiments/run", {
      method: "POST",
      body: JSON.stringify(config),
    }),

  listMutationExperiments: () => request<ExperimentSummary[]>("/mutation-lab/experiments"),

  getMutationExperiment: (id: string) =>
    request<ExperimentReport>(`/mutation-lab/experiments/${encodeURIComponent(id)}`),

  rerunMutationExperiment: (id: string) =>
    request<ExperimentReport>(`/mutation-lab/experiments/${encodeURIComponent(id)}/rerun`, {
      method: "POST",
    }),

  compareMutationExperiments: (baselineId: string, candidateId: string) =>
    request<ExperimentComparison>(
      `/mutation-lab/experiments/compare?baseline_id=${encodeURIComponent(
        baselineId
      )}&candidate_id=${encodeURIComponent(candidateId)}`
    ),

  getMutationExportUrl: (id: string, format: "csv" | "json") =>
    `${API_BASE}/mutation-lab/experiments/${encodeURIComponent(id)}/export?format=${format}`,
};
