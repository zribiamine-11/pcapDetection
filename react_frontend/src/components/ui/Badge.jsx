/**
 * Generic badge component.
 */
function Badge({ children, variant = "default", className = "" }) {
  const variantMap = {
    default: "var(--text-secondary)",
    accent: "var(--accent)",
    success: "var(--success)",
    warning: "var(--warning)",
    danger: "var(--danger)",
    info: "var(--info)",
  };

  const color = variantMap[variant] || variantMap.default;

  return (
    <span
      className={`pda-badge ${className}`}
      style={{
        color,
        backgroundColor: `${color}15`,
        borderColor: `${color}30`,
      }}
    >
      {children}
    </span>
  );
}

export default Badge;
