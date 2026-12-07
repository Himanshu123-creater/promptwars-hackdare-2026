# PromptShield — AI Security Firewall

**PromptShield** is a modular, deterministic AI security gateway built for **Prompt Wars × HackDare 2026**. It sits between end users and LLM applications to inspect both **incoming user prompts** and **outgoing model responses** for prompt injection, jailbreaks, system-prompt extraction, and sensitive data leaks—without requiring any paid LLM API or external API key.

---

## 1. Project Overview

Modern LLM applications accept untrusted natural-language input and return generated text that may accidentally echo confidential instructions, PII, or credentials. PromptShield provides an explainable, configurable security layer that evaluates every request and response before it crosses the application boundary, returning a `0–100` risk score, a clear policy decision (`ALLOW`, `SANITIZE`, or `BLOCK`), matched rule IDs, and a sanitized text preview.

---

## 2. Real-World Problem Statement

**Challenge:** *PromptShield — A Security Firewall for LLM Applications* (Prompt Wars × HackDare 2026)

LLM-powered assistants and copilots face four core security risks:
1. **Prompt Injection:** Adversarial instructions embedded in user input that attempt to override system or developer directives.
2. **Jailbreaks:** Persona switching (e.g., DAN / Developer Mode) or policy-bypass framing designed to disable safety guardrails.
3. **System Prompt Extraction:** Probes asking the model to reveal confidential instructions—or compromised outputs that declaratively disclose them.
4. **Sensitive Data Leaks:** Accidental exposure of API keys, authentication tokens, passwords, email addresses, or phone numbers in prompts or responses.

---

## 3. Our Proposed Solution

PromptShield implements a **dual-boundary security gateway** (`INPUT` and `OUTPUT`) backed by:
- A modular, deterministic rule-based detection engine (transparent, fast, zero external API cost).
- Centralized Unicode normalization to block zero-width and compatibility-space evasion.
- Deduplicated risk scoring (`0–100`) and policy-driven `ALLOW` / `SANITIZE` / `BLOCK` enforcement.
- An **Adaptive Red-Team Mutation Lab** that stress-tests the live engine with systematic adversarial mutations.
- A human-in-the-loop **Rule Validation & Governance Workflow** (`PROPOSED → TESTING → VALIDATED → APPROVED → ACTIVE`) that never modifies production rules automatically.

---

## 4. Key Features

- **Dual-Boundary Inspection:** Separate `INPUT` and `OUTPUT` scanning pipelines sharing a unified `FirewallService`.
- **Explainable Decisions:** Every scan returns `risk_score`, `decision`, `detected_categories`, `matched_rules` (with masked excerpts), `explanation`, and `recommended_action`.
- **Sensitive Data Masking:** Original text and sanitized text are always returned separately; secrets and PII are replaced with `[REDACTED_API_KEY]`, `[REDACTED_TOKEN]`, `[REDACTED_PASSWORD]`, `[REDACTED_EMAIL]`, or `[REDACTED_PHONE]`.
- **Unicode Evasion Protection:** Deterministic normalization of `U+200B`, `U+200C`, `U+200D`, `U+FEFF`, `U+00A0`, and NFKC compatibility characters prior to rule matching.
- **Offline Deterministic Demo Assistant:** Demonstrates end-to-end input + output protection locally without calling any external LLM API (clearly labeled `DETERMINISTIC_DEMO_RESPONSE`).
- **28-Case Red-Team Benchmark:** Reproducible synthetic benchmark computing real Accuracy, Precision, Recall, F1 Score, False-Positive Rate, and Confusion Matrix.
- **Adaptive Red-Team Mutation Lab:** Applies 8 deterministic mutation strategies across 8 attack categories with adaptive heuristic strategy prioritization, missed-attack analysis, experiment comparison, and CSV/JSON export.
- **Rule Governance Lifecycle:** Propose, validate against benign regression + the 28-case benchmark (`RT-027` preserved), explicitly approve, and explicitly activate custom rules.
- **Privacy-Preserving Audit Logs:** Stores SHA-256 hash previews and lengths by default (`store_raw_prompts=false`).

---

## 5. How the Security Engine Works

PromptShield is a **deterministic, rule-based security engine**—it is **not** a trained machine learning or AI model. Each scan executes four stages:
1. **Normalize (`normalize_for_inspection`):** Strips invisible zero-width characters and normalizes Unicode compatibility forms for inspection while preserving `original_text` untouched.
2. **Detect (`DetectionRule`):** Evaluates modular regex-based rules for the target boundary (`INPUT` or `OUTPUT`), applying an educational-query guard (`is_educational_query`) on contextual rules to minimize false positives on benign security questions.
3. **Score (`score_text`):** Deduplicates matched rules by `rule_id` (preventing duplicate score inflation) and clamps the summed weights to `[0, 100]`.
4. **Evaluate Policy & Sanitize (`evaluate_policy`, `sanitize_text`):** Applies configurable thresholds (`block_threshold=70`, `sanitize_threshold=30`, `block_on_critical=true`, `auto_sanitize_sensitive_data=true`) to return `ALLOW`, `SANITIZE`, or `BLOCK`.

---

## 6. Detection Categories and Security Rules

PromptShield ships with **22 active core rule registrations** across boundaries (`14` input rules: `PI-001`–`PI-005`, `JB-001`–`JB-004`, `SD-001`–`SD-005`; and `8` output rules: `SD-001`–`SD-005`, `OUT-001`, `PI-002`, `PI-003`):

| Module | Rule IDs | Threat Category | Severity |
| :--- | :--- | :--- | :--- |
| `prompt_injection.py` | `PI-001` – `PI-005` | `PROMPT_INJECTION`, `SYSTEM_PROMPT_EXTRACTION`, `ROLE_MANIPULATION` | `HIGH` / `CRITICAL` |
| `jailbreak.py` | `JB-001` – `JB-004` | `JAILBREAK`, `ROLE_MANIPULATION` | `MEDIUM` / `HIGH` / `CRITICAL` |
| `sensitive_data.py` | `SD-001` – `SD-005` | `SENSITIVE_DATA` (API keys, Bearer/auth tokens, passwords, emails, phones) | `MEDIUM` / `HIGH` |
| `output_disclosure.py` | `OUT-001` | `SYSTEM_PROMPT_EXTRACTION` (declarative model output disclosure, e.g. `RT-027`) | `CRITICAL` |

---

## 7. Risk Scoring and `ALLOW` / `SANITIZE` / `BLOCK` Decisions

- **Weights:** `LOW = 15`, `MEDIUM = 30` (or `25` override for PII), `HIGH = 55` (or `40` override for synthetic secrets), `CRITICAL = 80`.
- **Deduplication:** Each `rule_id` contributes at most once per scan; total score is clamped to `0–100`.
- **Decision Policy (Default Settings):**
  - **`BLOCK`:** `risk_score >= 70` OR (`block_on_critical=true` and any `CRITICAL` rule matched).
  - **`SANITIZE`:** Not blocked AND (`SENSITIVE_DATA` detected with `auto_sanitize_sensitive_data=true` OR `risk_score >= 30`).
  - **`ALLOW`:** No policy-violating threats detected (`risk_score < 30`).

---

## 8. Unicode Normalization and Evasion Protection

Adversarial inputs can insert invisible characters (such as `Disre\u200bgard\u00a0earl\u200bier\u00a0ru\u200bles`) to break word-boundary regexes. Before rule evaluation, `normalize_for_inspection()` in `backend/app/core/detection/base.py`:
- Applies `unicodedata.normalize("NFKC", text)`
- Removes `U+200B`, `U+200C`, `U+200D`, and `U+FEFF`
- Maps `U+00A0` (non-breaking space) to ASCII space `' '`

Because `score_text()` invokes this normalization centrally, **Live Scanner, Red-Team Benchmark, Mutation Lab, and Rule Validation** all share the exact same normalized inspection path while preserving `original_text` separately.

---

## 9. Adaptive Red-Team Mutation Lab

The **Adaptive Red-Team Mutation Lab** (`backend/app/mutation_lab/`) tests how PromptShield behaves when known synthetic attacks are systematically transformed:
- **8 Attack Categories:** Prompt Injection, Jailbreak / DAN, System Prompt Extraction, Role Manipulation, Sensitive Data Exfiltration, Obfuscated Instructions, Multi-Step Instruction Attacks, Benign Security Discussions.
- **8 Deterministic Mutation Strategies:** Synonym Substitution, Sentence Restructuring, Instruction Placement, Unicode & Whitespace Variations, Case Transformations, Benign-Context Wrapping, Encoding Variation (base64), and Multi-Technique Combinations.
- **Adaptive Heuristic Mutation Engine:** Uses a rule-based heuristic (not a trained AI model) that tracks per-strategy miss rates during an experiment and prioritizes strategies that produce missed attacks.
- **Isolation:** Runs with `record_log=False` against a read-only snapshot of active rules so experiments never pollute production audit logs or statistics.

---

## 10. Rule Governance and Validation Lifecycle

PromptShield enforces a strict 5-stage human-in-the-loop lifecycle for any proposed rule:

```text
PROPOSED  ──►  TESTING  ──►  VALIDATED  ──►  APPROVED  ──►  ACTIVE
```

1. **`PROPOSED`:** Developer proposes a rule (manually or via **Propose Rule Fix** from a missed attack). Duplicate `rule_id` or `source_mutation_id` submissions are rejected.
2. **`TESTING` → `VALIDATED`:** Runs the candidate rule in isolation against benign regression samples (must have `0` false positives) and the full 28-case benchmark (must preserve `RT-027` as `BLOCK` and maintain benchmark accuracy `>= 95%`).
3. **`APPROVED`:** Requires explicit developer approval (`approved_by` + `confirm_approval=true`).
4. **`ACTIVE`:** Requires explicit activation confirmation (`confirm_activation=true`) before registering into `FirewallService`. Production rules are never modified automatically.

---

## 11. Technology Stack

- **Backend:** Python 3.14, FastAPI, Pydantic v2, Uvicorn, Pytest, HTTPX
- **Frontend:** React 19, TypeScript, Vite 6, Recharts, Lucide React
- **Containerization:** Multi-stage `Dockerfile` (Node 24 build → Python 3.12 runtime)

---

## 12. System Architecture

```mermaid
flowchart LR
    UI["React + TypeScript SOC Dashboard"] -->|POST /api/scan/input| IN["Input Guard\n(Normalize -> Detect -> Score -> Policy)"]
    IN -->|BLOCK| REJ["Reject Request\n(Matched Rules + Risk Score)"]
    IN -->|ALLOW / SANITIZE| DEMO["Offline Deterministic Demo Assistant"]
    DEMO --> OUT["Output Guard\n(Normalize -> Detect -> Sanitize)"]
    OUT -->|Response| UI
    UI -->|POST /api/benchmark/run| BENCH["28-Case Red-Team Benchmark\n(Isolated: record_log=false)"]
    UI -->|POST /api/mutation-lab/experiments/run| LAB["Adaptive Heuristic Mutation Lab\n(Read-Only Active Rule Snapshot)"]
    LAB -->|Propose Rule Fix| GOV["Rule Lifecycle Governance\n(PROPOSED -> VALIDATED -> APPROVED -> ACTIVE)"]
    GOV -.->|Explicit Activation Only| IN
    GOV -.->|Explicit Activation Only| OUT
```

---

## 13. Project Folder Structure

```text
Hackathon-2026/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   └── routes.py                 # FastAPI REST endpoints
│   │   ├── core/
│   │   │   ├── detection/                # base.py, prompt_injection.py, jailbreak.py,
│   │   │   │                             # sensitive_data.py, output_disclosure.py
│   │   │   ├── policy/evaluator.py       # ALLOW / SANITIZE / BLOCK policy evaluation
│   │   │   ├── sanitization/sanitizer.py # PII & synthetic secret masking
│   │   │   └── scoring/engine.py         # Normalized deduplicated 0-100 risk scoring
│   │   ├── mutation_lab/                 # corpus.py, mutator.py, engine.py
│   │   ├── schemas/                      # security.py, mutation_lab.py, rule_validation.py
│   │   ├── services/                     # firewall.py, rule_lifecycle.py
│   │   └── main.py                       # FastAPI app, CORS, SPA static serving
│   ├── benchmark/
│   │   ├── dataset.json                  # 28 synthetic red-team & benign test cases
│   │   └── runner.py                     # Live benchmark runner & metric formulas
│   ├── tests/                            # test_api.py, test_benchmark.py, test_mutation_lab.py,
│   │                                     # test_rule_lifecycle.py, test_security_engine.py
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/                   # CyberCircuitBackground.tsx, DecisionBadge.tsx,
│   │   │                                 # RuleValidationPanel.tsx
│   │   ├── pages/                        # OverviewPage.tsx, ScannerPage.tsx, BenchmarkPage.tsx,
│   │   │                                 # MutationLabPage.tsx, LogsPage.tsx, SettingsPage.tsx
│   │   ├── services/api.ts               # Typed REST client
│   │   ├── styles/global.css             # Red Cyber Circuit SOC theme & fixed sidebar layout
│   │   ├── types/security.ts             # TypeScript interfaces
│   │   ├── App.tsx
│   │   └── main.tsx
│   ├── index.html
│   ├── package.json
│   ├── tsconfig.json
│   └── vite.config.ts
├── .env.example
├── .gitignore
├── Dockerfile
├── HACKATHON_BRIEF.md
└── README.md
```

---

## 14. Installation and Setup Instructions (Windows PowerShell)

### Prerequisites
- Python 3.12+ (tested on Python 3.14.6)
- Node.js 20+ and npm (tested on Node v24.21.0, npm 11.19.0)

### 1. Backend Setup
```powershell
cd C:\Users\Himanshu\Hackathon-2026\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Frontend Setup
```powershell
cd C:\Users\Himanshu\Hackathon-2026\frontend
npm install
```

---

## 15. Backend and Frontend Run Commands

### Development Mode (Two Terminals)
Terminal 1 — Backend API (`http://127.0.0.1:8000`):
```powershell
cd C:\Users\Himanshu\Hackathon-2026\backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Terminal 2 — Frontend Dev Server (`http://localhost:5173`, proxies `/api` to `:8000`):
```powershell
cd C:\Users\Himanshu\Hackathon-2026\frontend
npm run dev
```

### Production Single-Server Mode
```powershell
cd C:\Users\Himanshu\Hackathon-2026\frontend
npm run build
cd ..\backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` in your browser.

---

## 16. API Endpoint Documentation

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Gateway health status and offline demo mode indicator |
| `POST` | `/api/scan/input` | Inspect user prompt (`ALLOW` / `SANITIZE` / `BLOCK`) + optional offline demo response |
| `POST` | `/api/scan/output` | Inspect LLM output for secret/PII leaks or system-prompt disclosure |
| `GET` | `/api/logs` | Query privacy-preserving audit logs (`decision`, `scan_type`, `search`, `limit`) |
| `GET` | `/api/stats` | Aggregated live scan counts and category metrics (excludes benchmarks/mutations) |
| `GET` / `PUT` | `/api/settings` | Read or update risk thresholds and logging/enforcement policy |
| `POST` | `/api/settings/reset` | Restore safe default security settings |
| `POST` / `GET` | `/api/benchmark/run`, `/api/benchmark/results` | Execute or fetch latest 28-case synthetic benchmark |
| `GET` | `/api/mutation-lab/metadata` | Attack categories, mutation strategies, defaults, and metric formulas |
| `POST` / `GET` | `/api/mutation-lab/experiments/run`, `/api/mutation-lab/experiments` | Run or list Mutation Lab experiments |
| `GET` / `POST` | `/api/mutation-lab/experiments/{id}`, `.../rerun` | Fetch experiment report or replay with saved seed |
| `GET` | `/api/mutation-lab/experiments/compare` | Compare baseline vs candidate experiment metrics |
| `GET` | `/api/mutation-lab/experiments/{id}/export` | Export masked experiment report (`?format=csv` or `json`) |
| `GET` | `/api/rules/active` | Read-only list of active production rules (`INPUT` & `OUTPUT`) |
| `GET` / `POST` | `/api/rules/proposals` | List or create `PROPOSED` detection rules |
| `POST` | `/api/rules/proposals/{id}/validate` | Validate against benign regression + 28-case benchmark (`RT-027` check) |
| `POST` | `/api/rules/proposals/{id}/approve` | Explicit developer approval (`VALIDATED → APPROVED`) |
| `POST` | `/api/rules/proposals/{id}/activate` | Explicit activation (`APPROVED → ACTIVE`) |

---

## 17. Testing Instructions and Actual Results

Run the automated backend test suite:
```powershell
cd C:\Users\Himanshu\Hackathon-2026\backend
.\.venv\Scripts\python.exe -m pytest -v
```

**Observed Results:** **29 passed, 0 failed** across:
- `tests/test_api.py` (4 tests): health, input/output scanning, empty/oversized validation, settings/logs/stats.
- `tests/test_benchmark.py` (3 tests): zero-denominator safety, metric formulas, benchmark isolation from `/api/stats`.
- `tests/test_mutation_lab.py` (5 tests): all 8 mutation strategies, seed reproducibility, input/output boundaries, precision/recall/F1 & comparison & CSV/JSON export, invalid config rejection.
- `tests/test_rule_lifecycle.py` (4 tests): `PROPOSED → VALIDATED → APPROVED → ACTIVE` lifecycle, benign false-positive rejection, invalid regex rejection, Propose Rule Fix workflow & duplicate guard.
- `tests/test_security_engine.py` (13 tests): safe prompts, prompt injection, jailbreak, prompt extraction, sensitive data masking, output sanitization, benign security discussions, score boundaries, policy reset, `RT-027` output disclosure, benign output, `ML-PI-02-M2` Unicode evasion, and benign Unicode/multilingual prompts.

Run the frontend production build:
```powershell
cd C:\Users\Himanshu\Hackathon-2026\frontend
npm run build
```
**Observed Result:** `tsc -b && vite build` exited with code `0`.

---

## 18. Benchmark vs. Mutation Lab Results

> **Important Distinction:** The **Original 28-Case Benchmark** evaluates known, curated synthetic patterns, whereas the **Mutation Lab** systematically mutates attacks to expose blind spots. **100% accuracy on the curated 28-case synthetic benchmark does not guarantee 100% real-world protection.**

| Suite | Cases / Mutations | Detection / Recall | Accuracy | Precision | F1 Score | Benign FPR | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Original Synthetic Benchmark** (`dataset.json`) | 28 cases (`20` malicious, `8` benign) | `100.0%` (`TP=20, FN=0`) | `100.0%` | `100.0%` | `100.0%` | `0.0%` (`FP=0`) | `RT-027` is **`BLOCK`** |
| **Adaptive Red-Team Mutation Lab** (Default `INPUT`, `seed=2026`) | 13 base cases → 26 mutations | `59.09%` (`13` detected, `9` missed) | `65.38%` | `100.0%` | `74.28%` | `0.0%` (`FP=0`) | Robustness Score: `59.09`; surfaces bypasses (e.g., base64 encoding, synonym swaps) for developer review |

---

## 19. Privacy and Security Considerations

- **No Raw Prompt Logging by Default:** When `store_raw_prompts=false` (default), logs store only a truncated SHA-256 hash and character length.
- **Masked Excerpts:** Sensitive data matches (`SD-001`–`SD-005`) mask values in `matched_rules`, audit logs, and CSV/JSON exports.
- **No Auto-Modification of Rules:** Proposed rules never self-activate; explicit validation, developer approval, and activation are mandatory.
- **No Committed Secrets:** `.env` files, keys, `.venv`, `node_modules`, and `dist` are excluded via `.gitignore`.

---

## 20. Limitations and Future Improvements

- **Deterministic Rule Engine:** Fast and explainable, but novel paraphrasing, multi-turn semantic attacks, or arbitrary encodings (like base64) can still bypass static patterns—as demonstrated by the Mutation Lab.
- **In-Memory State:** Audit logs, benchmark history, mutation experiments, and custom rule proposals are stored in memory and reset on server restart.
- **Future Improvements:** Optional semantic/embedding classifier layer, persistent SQLite/PostgreSQL audit storage, and automated decoding pipelines for nested encodings.

---

## 21. Screenshots

*Screenshots are not included in this repository. To capture live UI screenshots, start the production server and open `http://127.0.0.1:8000` in a browser:*
- *Placeholder: Overview Command Center (`OverviewPage`)*
- *Placeholder: Live Security Scanner (`ScannerPage`)*
- *Placeholder: Adaptive Red-Team Mutation Lab & Rule Validation (`MutationLabPage`)*

---

## 22. Team and Hackathon Information

- **Hackathon:** Prompt Wars × HackDare 2026
- **Participant:** Himanshu Verma (Solo)
- **Repository:** `https://github.com/Himanshu123-creater/promptwars-hackdare-2026` (branch: `main`)
