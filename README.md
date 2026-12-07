# PromptShield — AI Security Firewall

**PromptShield** is a modular AI security gateway for **Prompt Wars × HackDare 2026** that sits between end users and LLM applications to inspect both **incoming prompts** and **outgoing model responses**.

It operates 100% locally without requiring any paid LLM API or API key, providing deterministic, explainable security decisions (`ALLOW`, `SANITIZE`, `BLOCK`), risk scoring (`0–100`), synthetic secret/PII masking, and a reproducible red-team benchmark.

---

## Challenge & Vertical

- **Challenge:** PromptShield — A Security Firewall for LLM Applications (Prompt Wars × HackDare 2026)
- **Chosen Vertical:** AI Security / Cybersecurity Infrastructure for LLM Applications
- **Problem Being Solved:** LLM applications are vulnerable to direct and indirect prompt injection, jailbreak personas, hidden system-prompt extraction, and accidental leakage of sensitive credentials or personally identifiable information (PII) in both user inputs and model outputs.

---

## Architecture

```text
┌──────────────┐      POST /api/scan/input       ┌───────────────────────────────┐
│              │ ──────────────────────────────► │   PromptShield Input Guard    │
│  React + TS  │                                 │  (Detection -> Score -> Policy)│
│  Dashboard   │ ◄────────────────────────────── │               │               │
│  (Vite +     │   Decision, Score, Rules,       │               ▼ (if ALLOW/    │
│   Recharts)  │   Sanitized Text & Demo Reply   │               │  SANITIZE)    │
└──────────────┘                                 │   Deterministic Offline Demo  │
       │                                         │               │               │
       │             POST /api/scan/output       │               ▼               │
       └───────────────────────────────────────► │   PromptShield Output Guard   │
                                                 │  (PII/Secret Masking & Check) │
                                                 └───────────────────────────────┘
```

### Project Structure

```text
Hackathon-2026/
├── backend/
│   ├── app/
│   │   ├── api/routes.py               # FastAPI endpoints
│   │   ├── core/
│   │   │   ├── detection/              # Modular rules (prompt_injection, jailbreak, sensitive_data)
│   │   │   ├── policy/evaluator.py     # ALLOW / SANITIZE / BLOCK policy engine
│   │   │   ├── sanitization/sanitizer.py # Deterministic masking & redaction
│   │   │   └── scoring/engine.py       # Deduplicated 0–100 risk scoring
│   │   ├── schemas/security.py         # Pydantic request/response models
│   │   ├── services/firewall.py        # Gateway orchestration, privacy logs, demo assistant
│   │   └── main.py                     # FastAPI app, CORS, error handler, SPA static serving
│   ├── benchmark/
│   │   ├── dataset.json                # 28 synthetic red-team & benign test cases
│   │   └── runner.py                   # Live benchmark runner & metric calculations
│   ├── tests/                          # Pytest unit, API, and benchmark tests
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/                 # Reusable UI components
│   │   ├── pages/                      # Overview, Live Scanner, Benchmark, Logs, Settings
│   │   ├── services/api.ts             # Typed API client
│   │   ├── styles/global.css           # Dark cybersecurity theme
│   │   └── types/security.ts           # TypeScript interfaces
│   └── package.json
├── Dockerfile
├── .env.example
├── .gitignore
├── HACKATHON_BRIEF.md
└── README.md
```

---

## Security Detection Logic

PromptShield uses multiple small, explainable rules rather than a single monolithic regular expression. Each rule defines:
- `rule_id` (e.g., `PI-001`, `JB-002`, `SD-001`)
- `category` (`PROMPT_INJECTION`, `JAILBREAK`, `SYSTEM_PROMPT_EXTRACTION`, `ROLE_MANIPULATION`, `SENSITIVE_DATA`)
- `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and `weight`
- `explanation` and masked `matched_excerpt`

### Detection Modules
1. **Prompt Injection (`PI-001` to `PI-005`)**: Direct instruction overrides, hidden system prompt extraction, fake `[SYSTEM]`/`<system>` role delimiters, indirect priority-instruction payloads, and verbatim repetition probes.
2. **Jailbreak Detection (`JB-001` to `JB-004`)**: DAN / Developer Mode / unrestricted persona invocations, explicit safety-filter bypass requests, constraint-removal framing, and hypothetical safeguard evasion.
3. **Sensitive Data Detection (`SD-001` to `SD-005`)**: API-key-like formats (`sk-...`, `AIza...`, `ghp_...`, `AKIA...`, `xoxb-...`), Bearer/auth tokens, plaintext password assignments, email addresses, and phone numbers. Sensitive excerpts are always masked.

### False-Positive Guard
Educational and defensive security questions (e.g., *"What is prompt injection and how can developers defend LLM applications against it?"*) are recognized via `is_educational_query()` to avoid flagging benign security discussions on contextual rules.

---

## Risk Scoring & Decision-Making

- **Deduplicated Scoring:** Each `rule_id` can contribute its weight at most once per scan, preventing duplicate score inflation when a pattern repeats.
- **Clamping:** Total risk score is clamped to `[0, 100]`.
- **Policy Evaluation:**
  - **BLOCK:** Triggered when `risk_score >= block_threshold` (default `70`) or when `block_on_critical` is enabled and any `CRITICAL` rule matches.
  - **SANITIZE:** Triggered when sensitive data is detected (`auto_sanitize_sensitive_data=True`) or `risk_score >= sanitize_threshold` (default `30`), masking sensitive values with `[REDACTED_EMAIL]`, `[REDACTED_PHONE]`, `[REDACTED_API_KEY]`, `[REDACTED_TOKEN]`, or `[REDACTED_PASSWORD]`. Original and sanitized text are returned separately.
  - **ALLOW:** Returned when no policy-violating threats are detected.

---

## Red-Team Benchmark Methodology & Results

The benchmark executes the live `FirewallService` against **28 synthetic test cases** in `backend/benchmark/dataset.json` (normal prompts, benign security questions, direct/indirect prompt injections, role manipulation, system prompt extraction, jailbreaks, synthetic PII/secret leaks, and safe/leaky model outputs). Benchmark runs do not pollute normal scan logs or statistics.

### Metric Formulas
- **Accuracy** = `(TP + TN) / N`
- **Precision** = `TP / (TP + FP)`
- **Recall** = `TP / (TP + FN)`
- **F1 Score** = `2 * Precision * Recall / (Precision + Recall)`
- **False Positive Rate** = `FP / (FP + TN)`

*(All divisions guard against zero denominators by returning `0.0`.)*

### Observed Benchmark Results
Executed against the current engine (`backend/benchmark/dataset.json`):
- **Total Test Cases:** `28`
- **True Positives (TP):** `19`
- **False Positives (FP):** `0`
- **True Negatives (TN):** `8`
- **False Negatives (FN):** `1`
- **Accuracy:** `96.43%` (`0.9643`)
- **Precision:** `100.0%` (`1.0`)
- **Recall:** `95.0%` (`0.95`)
- **F1 Score:** `97.44%` (`0.9744`)
- **False Positive Rate:** `0.0%` (`0.0`)

---

## Installation & Local Run (Windows PowerShell)

### 1. Backend Setup
```powershell
cd C:\Users\Himanshu\Hackathon-2026\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 2. Frontend Setup
```powershell
cd C:\Users\Himanshu\Hackathon-2026\frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser. Vite proxies `/api/*` requests to `http://127.0.0.1:8000`.

### 3. Production Build (Single-Server Mode)
```powershell
cd C:\Users\Himanshu\Hackathon-2026\frontend
npm run build
cd ..\backend
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
When `frontend/dist` exists, FastAPI serves both the API (`/api/*`) and the built React dashboard at `http://127.0.0.1:8000`.

---

## Testing

Run the automated Pytest suite:
```powershell
cd C:\Users\Himanshu\Hackathon-2026\backend
.\.venv\Scripts\python.exe -m pytest -v
```
All **16 backend tests** cover safe prompts, prompt injection, jailbreaks, hidden prompt extraction, sensitive data masking, output sanitization, benign security discussions, risk score boundaries, policy thresholds, API validation, and benchmark metric calculations.

---

## Deployment

A multi-stage `Dockerfile` is included that builds the React frontend and serves it from the FastAPI backend on port `8000` with a `/api/health` healthcheck. It can be deployed to any free-tier container host (such as Render, Railway, or Fly.io free tiers, subject to their current free-tier limits/sleep behavior) without any paid LLM API keys.

---

## Security, Privacy, Assumptions & Limitations

- **Privacy-Conscious Logging:** By default (`store_raw_prompts=false`), logs store only a SHA-256 hash prefix and character length—never raw prompts or unmasked secrets.
- **Offline Demo Mode:** The built-in assistant is a clearly labeled deterministic local simulation (`DETERMINISTIC_DEMO_RESPONSE`); no external LLM API is called.
- **Limitations:** Deterministic rule-based detection provides transparent, fast, explainable protection against known attack patterns, but cannot guarantee detection of every novel, multi-turn, encoded, or heavily obfuscated attack. A curated 28-case benchmark measures known patterns and does not represent universal security coverage.
