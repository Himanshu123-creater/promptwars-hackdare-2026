import { useEffect, useState } from "react";
import { RotateCcw, Save } from "lucide-react";
import { api } from "../services/api";
import type { SecuritySettings } from "../types/security";

export function SettingsPage() {
  const [settings, setSettings] = useState<SecuritySettings | null>(null);
  const [draft, setDraft] = useState<SecuritySettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [confirmWeaken, setConfirmWeaken] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    async function load() {
      try {
        const data = await api.getSettings();
        setSettings(data);
        setDraft(data);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load settings.");
      } finally {
        setLoading(false);
      }
    }
    void load();
  }, []);

  function isWeakeningSecurity(next: SecuritySettings): boolean {
    return (
      next.block_threshold > 70 ||
      !next.block_on_critical ||
      !next.auto_sanitize_sensitive_data ||
      next.store_raw_prompts
    );
  }

  async function commitSave(force = false) {
    if (!draft) return;
    if (draft.sanitize_threshold >= draft.block_threshold) {
      setError("Sanitize threshold must be strictly lower than block threshold.");
      return;
    }
    if (!force && isWeakeningSecurity(draft)) {
      setConfirmWeaken(true);
      return;
    }

    setSaving(true);
    setError(null);
    setMessage(null);
    setConfirmWeaken(false);
    try {
      const updated = await api.updateSettings(draft);
      setSettings(updated);
      setDraft(updated);
      setMessage("Security policy updated successfully.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update settings.");
    } finally {
      setSaving(false);
    }
  }

  async function handleReset() {
    setSaving(true);
    setError(null);
    setMessage(null);
    setConfirmWeaken(false);
    try {
      const defaults = await api.resetSettings();
      setSettings(defaults);
      setDraft(defaults);
      setMessage("Restored safe default security policy.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reset settings.");
    } finally {
      setSaving(false);
    }
  }

  if (loading || !draft || !settings) {
    return <div className="cti-panel">Loading security policy settings...</div>;
  }

  return (
    <div className="stack">
      <header className="cti-header-bar">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <h1 className="page-title mono" style={{ letterSpacing: "0.03em" }}>
              POLICY & GATEWAY SETTINGS
            </h1>
            <p className="page-subtitle">
              Configure risk thresholds, enforcement policies, and privacy-preserving logging defaults.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={saving}
            onClick={() => void handleReset()}
          >
            <RotateCcw size={14} aria-hidden="true" />
            Restore Safe Defaults
          </button>
        </div>
        <div className="cti-meta-strip">
          <span>
            BLOCK_THRESHOLD: <strong style={{ color: "var(--block-fg)" }}>{settings.block_threshold}/100</strong>
          </span>
          <span>
            SANITIZE_THRESHOLD: <strong style={{ color: "var(--sanitize-fg)" }}>{settings.sanitize_threshold}/100</strong>
          </span>
          <span>
            CRITICAL_BLOCK: <strong style={{ color: "var(--allow-fg)" }}>{settings.block_on_critical ? "ENABLED" : "DISABLED"}</strong>
          </span>
        </div>
      </header>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}
      {message && (
        <div className="alert" role="status" style={{ borderColor: "var(--allow-border)" }}>
          {message}
        </div>
      )}

      {confirmWeaken && (
        <div className="alert alert-warn stack" role="alertdialog" aria-label="Confirm weakening security policy">
          <div>
            <strong>Security Warning:</strong> One or more changes weaken default protection
            (higher block threshold, disabled critical blocking, disabled auto-sanitization, or
            raw prompt logging). Confirm you want to apply these settings.
          </div>
          <div className="row">
            <button
              type="button"
              className="btn btn-danger"
              disabled={saving}
              onClick={() => void commitSave(true)}
            >
              Confirm & Apply
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setConfirmWeaken(false)}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      <div className="cti-panel stack">
        <div className="grid-2">
          <div className="code-box">
            <label htmlFor="block-threshold" style={{ fontWeight: 600, display: "block", marginBottom: 6 }}>
              Block Threshold ({draft.block_threshold}/100)
            </label>
            <input
              id="block-threshold"
              type="range"
              min={20}
              max={100}
              value={draft.block_threshold}
              onChange={(e) => setDraft({ ...draft, block_threshold: Number(e.target.value) })}
              style={{ width: "100%" }}
            />
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>
              Requests at or above this risk score are blocked. Safe default: 70.
            </div>
          </div>

          <div className="code-box">
            <label htmlFor="sanitize-threshold" style={{ fontWeight: 600, display: "block", marginBottom: 6 }}>
              Sanitize Threshold ({draft.sanitize_threshold}/100)
            </label>
            <input
              id="sanitize-threshold"
              type="range"
              min={5}
              max={95}
              value={draft.sanitize_threshold}
              onChange={(e) => setDraft({ ...draft, sanitize_threshold: Number(e.target.value) })}
              style={{ width: "100%" }}
            />
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>
              Requests at or above this score (below block) trigger sanitization. Safe default: 30.
            </div>
          </div>
        </div>

        <div className="stack" style={{ gap: 10 }}>
          <label className="row" style={{ cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={draft.block_on_critical}
              onChange={(e) => setDraft({ ...draft, block_on_critical: e.target.checked })}
            />
            <span>
              <strong>Block immediately on CRITICAL rules</strong> — automatically block prompt
              injection, jailbreak, or system-prompt extraction rules marked CRITICAL.
            </span>
          </label>

          <label className="row" style={{ cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={draft.auto_sanitize_sensitive_data}
              onChange={(e) =>
                setDraft({ ...draft, auto_sanitize_sensitive_data: e.target.checked })
              }
            />
            <span>
              <strong>Auto-sanitize detected sensitive data</strong> — mask emails, phone numbers,
              passwords, API keys, and tokens before forwarding or returning text.
            </span>
          </label>

          <label className="row" style={{ cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={draft.store_raw_prompts}
              onChange={(e) => setDraft({ ...draft, store_raw_prompts: e.target.checked })}
            />
            <span>
              <strong>Store sanitized text preview in logs</strong> — when unchecked (recommended),
              logs store only a cryptographic SHA-256 hash and length.
            </span>
          </label>
        </div>

        <div style={{ maxWidth: 280 }}>
          <label htmlFor="max-chars" style={{ fontWeight: 600, display: "block", marginBottom: 6 }}>
            Maximum Input Length (chars)
          </label>
          <input
            id="max-chars"
            type="number"
            className="input mono"
            min={500}
            max={32000}
            value={draft.max_input_chars}
            onChange={(e) => setDraft({ ...draft, max_input_chars: Number(e.target.value) })}
          />
        </div>

        <div className="row">
          <button
            type="button"
            className="btn btn-primary"
            disabled={saving}
            onClick={() => void commitSave(false)}
          >
            <Save size={15} aria-hidden="true" />
            {saving ? "Saving..." : "Save Policy"}
          </button>
        </div>
      </div>
    </div>
  );
}
