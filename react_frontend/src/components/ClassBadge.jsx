import { ACTIONS, CLASS_BY_KEY } from "../constants";
import Badge from "./ui/Badge";

// Attack class: a colored dot carries identity, the text stays in text ink.
export function ClassBadge({ label }) {
  const c = CLASS_BY_KEY[label] || { label, color: "var(--text-secondary)" };
  return (
    <span className="class-badge">
      <span className="class-dot" style={{ background: c.color }} aria-hidden="true" />
      {c.label}
    </span>
  );
}

export function ActionBadge({ action }) {
  const a = ACTIONS[action] || { label: action, tone: "default" };
  return <Badge variant={a.tone}>{a.label}</Badge>;
}
