// The 4 classes of the model, in the model's order. Colors: validated categorical
// slots 1-4 (dark surface), fixed per class so a filter never repaints a class.
export const CLASSES = [
  { key: "Normal", label: "Normal", color: "#338ced" },
  { key: "PortScan", label: "Port Scan", color: "#e76624" },
  { key: "SYN_Flood", label: "SYN Flood", color: "#00a888" },
  { key: "HTTP_Flood", label: "HTTP Flood", color: "#d28e05" },
];

export const CLASS_BY_KEY = Object.fromEntries(CLASSES.map((c) => [c.key, c]));
export const ATTACKS = CLASSES.filter((c) => c.key !== "Normal");

export const ACTIONS = {
  alert: { label: "Alert", tone: "warning" },
  blocked: { label: "Blocked", tone: "danger" },
  extended: { label: "Block extended", tone: "danger" },
  whitelisted: { label: "Whitelisted", tone: "info" },
};

export function formatTime(t) {
  return new Date(t * 1000).toLocaleTimeString([], { hour12: false });
}

export function formatDateTime(t) {
  const d = new Date(t * 1000);
  return `${d.toLocaleDateString()} ${d.toLocaleTimeString([], { hour12: false })}`;
}

export function formatDuration(seconds) {
  const s = Math.max(0, Math.round(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h) return `${h}h ${String(m).padStart(2, "0")}m`;
  if (m) return `${m}m ${String(r).padStart(2, "0")}s`;
  return `${r}s`;
}

export const formatNumber = (n) => (n ?? 0).toLocaleString();
