import { AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";
import type { Decision } from "../types/security";

export function DecisionBadge({ decision }: { decision: Decision }) {
  if (decision === "ALLOW") {
    return (
      <span className="badge badge-allow">
        <CheckCircle2 size={13} aria-hidden="true" />
        ALLOW
      </span>
    );
  }
  if (decision === "SANITIZE") {
    return (
      <span className="badge badge-sanitize">
        <AlertTriangle size={13} aria-hidden="true" />
        SANITIZE
      </span>
    );
  }
  return (
    <span className="badge badge-block">
      <ShieldAlert size={13} aria-hidden="true" />
      BLOCK
    </span>
  );
}
