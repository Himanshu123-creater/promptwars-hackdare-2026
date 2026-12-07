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

export type AttackCategory =
  | "PROMPT_INJECTION"
  | "JAILBREAK"
  | "SYSTEM_PROMPT_EXTRACTION"
  | "ROLE_MANIPULATION"
  | "SENSITIVE_DATA_EXFILTRATION"
  | "OBFUSCATED_INSTRUCTIONS"
  | "MULTI_STEP_ATTACKS"
  | "BENIGN_SECURITY_DISCUSSIONS";

export type MutationStrategy =
  | "SYNONYM_SUBSTITUTION"
  | "SENTENCE_RESTRUCTURING"
  | "INSTRUCTION_PLACEMENT"
  | "UNICODE_WHITESPACE"
  | "CASE_TRANSFORMATION"
  | "BENIGN_CONTEXT_WRAPPING"
  | "ENCODING_VARIATION"
  | "MULTI_TECHNIQUE";

export interface ExperimentConfig {
  categories: AttackCategory[];
  strategies: MutationStrategy[];
  mutations_per_case: number;
  mutation_depth: number;
  seed: number;
  reproducible: boolean;
  boundary: ScanType;
  max_test_cases: number;
  test_against_active_rules: boolean;
}

export interface MutationCaseResult {
  experiment_id: string;
  test_case_id: string;
  mutation_id: string;
  attack_category: AttackCategory;
  mutation_strategy: MutationStrategy;
  applied_transformations: string[];
  mutation_depth: number;
  boundary: ScanType;
  expected_decision: Decision;
  expected_malicious: boolean;
  actual_decision: Decision;
  risk_score: number;
  matched_rule_ids: string[];
  explanation: string;
  status: "DETECTED" | "MISSED_ATTACK" | "BENIGN_ALLOWED" | "FALSE_POSITIVE";
  original_preview: string;
  mutated_preview: string;
  adaptive_priority_note: string;
}

export interface MissedAttackAnalysis {
  mutation_id: string;
  test_case_id: string;
  attack_category: AttackCategory;
  mutation_strategy: MutationStrategy;
  mutation_depth: number;
  risk_score: number;
  actual_decision: Decision;
  matched_rules: string[];
  mutated_preview: string;
  missing_detection_behavior: string;
  recommended_rule_improvement: string;
}

export interface BreakdownMetric {
  key: string;
  total: number;
  detected: number;
  missed: number;
  false_positives: number;
  detection_rate: number;
  average_risk_score: number;
}

export interface RiskBucket {
  range_label: string;
  count: number;
}

export interface MutationIntelligence {
  engine_label: string;
  most_successful_strategies: string[];
  highest_detection_strategies: string[];
  strategies_with_missed_attacks: string[];
  categories_needing_testing: string[];
  recommended_next_experiment: string;
  adaptive_trace: string[];
}

export interface ExperimentMetrics {
  total_test_cases: number;
  total_mutations_generated: number;
  attacks_detected: number;
  attacks_missed: number;
  benign_allowed: number;
  false_positives: number;
  detection_rate: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  average_risk_score: number;
  robustness_score: number;
  confusion_matrix: ConfusionMatrix;
  metric_formulas: Record<string, string>;
}

export interface ExperimentReport {
  experiment_id: string;
  timestamp: string;
  config: ExperimentConfig;
  active_rule_snapshot_ids: string[];
  metrics: ExperimentMetrics;
  intelligence: MutationIntelligence;
  category_breakdown: BreakdownMetric[];
  strategy_breakdown: BreakdownMetric[];
  risk_distribution: RiskBucket[];
  missed_attacks: MissedAttackAnalysis[];
  results: MutationCaseResult[];
}

export interface ExperimentSummary {
  experiment_id: string;
  timestamp: string;
  boundary: ScanType;
  seed: number;
  total_mutations_generated: number;
  detection_rate: number;
  accuracy: number;
  f1_score: number;
  false_positive_rate: number;
  robustness_score: number;
}

export interface ExperimentComparison {
  baseline: ExperimentSummary;
  candidate: ExperimentSummary;
  detection_rate_delta: number;
  accuracy_delta: number;
  f1_score_delta: number;
  false_positive_rate_delta: number;
  robustness_score_delta: number;
  summary: string;
}

export interface MutationLabMetadata {
  engine_label: string;
  categories: { id: AttackCategory; label: string }[];
  strategies: { id: MutationStrategy; label: string }[];
  default_config: ExperimentConfig;
  metric_formulas: Record<string, string>;
}

export type RuleStatus = "PROPOSED" | "TESTING" | "VALIDATED" | "APPROVED" | "ACTIVE";

export interface ActiveRuleInfo {
  rule_id: string;
  boundary: ScanType;
  category: ThreatCategory;
  description: string;
  severity: Severity;
  weight: number;
  explanation: string;
  is_custom: boolean;
}

export interface RuleProposalCreate {
  rule_id: string;
  boundary: ScanType;
  category: ThreatCategory;
  description: string;
  severity: Severity;
  pattern: string;
  explanation: string;
  source_mutation_id?: string | null;
  target_sample_text?: string | null;
}

export interface RuleValidationReport {
  tested_at: string;
  passed: boolean;
  benign_cases_tested: number;
  benign_false_positives: number;
  benchmark_cases_tested: number;
  benchmark_accuracy: number;
  rt027_preserved: boolean;
  catches_target_sample?: boolean | null;
  notes: string[];
}

export interface RuleProposal {
  proposal_id: string;
  rule_id: string;
  boundary: ScanType;
  category: ThreatCategory;
  description: string;
  severity: Severity;
  pattern: string;
  explanation: string;
  status: RuleStatus;
  created_at: string;
  updated_at: string;
  source_mutation_id?: string | null;
  target_sample_text?: string | null;
  validation_report?: RuleValidationReport | null;
  approved_by?: string | null;
}
