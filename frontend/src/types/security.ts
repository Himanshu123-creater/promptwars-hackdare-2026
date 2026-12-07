export type Decision = "ALLOW" | "SANITIZE" | "BLOCK";
export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type ScanType = "INPUT" | "OUTPUT";

export type ThreatCategory =
  | "PROMPT_INJECTION"
  | "JAILBREAK"
  | "SYSTEM_PROMPT_EXTRACTION"
  | "ROLE_MANIPULATION"
  | "SENSITIVE_DATA";

export interface MatchedRule {
  rule_id: string;
  category: ThreatCategory;
  description: string;
  severity: Severity;
  weight: number;
  explanation: string;
  matched_excerpt?: string | null;
}

export interface DemoLLMResponse {
  label: string;
  notice: string;
  response_text: string;
  output_scan_decision: Decision;
  output_risk_score: number;
}

export interface ScanResponse {
  scan_id: string;
  scan_type: ScanType;
  timestamp: string;
  risk_score: number;
  decision: Decision;
  detected_categories: ThreatCategory[];
  matched_rules: MatchedRule[];
  explanation: string;
  recommended_action: string;
  original_text: string;
  sanitized_text: string;
  limitation_notice: string;
  demo_llm_response?: DemoLLMResponse | null;
}

export interface SecuritySettings {
  block_threshold: number;
  sanitize_threshold: number;
  block_on_critical: boolean;
  auto_sanitize_sensitive_data: boolean;
  store_raw_prompts: boolean;
  max_input_chars: number;
}

export interface LogEntry {
  scan_id: string;
  timestamp: string;
  scan_type: ScanType;
  decision: Decision;
  risk_score: number;
  detected_categories: ThreatCategory[];
  matched_rule_ids: string[];
  preview: string;
  explanation: string;
}

export interface StatsResponse {
  total_scans: number;
  allowed_count: number;
  sanitized_count: number;
  blocked_count: number;
  input_scans: number;
  output_scans: number;
  category_counts: Record<string, number>;
  average_risk_score: number;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  timestamp: string;
  llm_mode: string;
}

export interface CategoryMetric {
  category: string;
  total: number;
  detected: number;
  missed: number;
  exact_decision_matches: number;
  detection_rate: number;
}

export interface ConfusionMatrix {
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
}

export interface BenchmarkCaseResult {
  id: string;
  scan_type: ScanType;
  expected_decision: Decision;
  actual_decision: Decision;
  expected_category: string;
  detected_categories: string[];
  risk_score: number;
  passed: boolean;
  preview: string;
  explanation: string;
}

export interface BenchmarkResult {
  timestamp: string;
  total_cases: number;
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  confusion_matrix: ConfusionMatrix;
  per_category: CategoryMetric[];
  case_results: BenchmarkCaseResult[];
  methodology_note: string;
}
