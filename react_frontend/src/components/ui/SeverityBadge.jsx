/**
 * Severity badge using backend severity values.
 */
const SEVERITY_CONFIG = {
  critical: { label: "Critical", color: "var(--severity-critical)" },
  high: { label: "High", color: "var(--severity-high)" },
  medium: { label: "Medium", color: "var(--severity-medium)" },
  low: { label: "Low", color: "var(--severity-low)" },
  informational: { label: "Info", color: "var(--severity-info)" },
};

function SeverityBadge({ severity = "low" }) {
  const key = severity.toLowerCase();
  const config = SEVERITY_CONFIG[key] || SEVERITY_CONFIG.informational;

  return (
    <span
      className="pda-badge pda-severity-badge"
      style={{
        color: config.color,
        backgroundColor: `${config.color}18`,
        borderColor: `${config.color}35`,
      }}
    >
      {config.label}
    </span>
  );
}

export default SeverityBadge;
