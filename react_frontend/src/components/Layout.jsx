import { NavLink } from "react-router-dom";
import { useStatus } from "../context/StatusContext";
import { formatDuration } from "../constants";
import { ActivityIcon, BanIcon, InfoIcon, LayoutDashboardIcon, ShieldAlertIcon } from "./icons";

const LINKS = [
  { to: "/", label: "Live Dashboard", icon: LayoutDashboardIcon, end: true },
  { to: "/alerts", label: "Alerts", icon: ShieldAlertIcon },
  { to: "/ips", label: "IPS · Blocked IPs", icon: BanIcon },
  { to: "/about", label: "About", icon: InfoIcon },
];

function IdsIndicator() {
  const { data, error } = useStatus();
  const online = data && !error;
  return (
    <div className={`ids-indicator ${online ? "is-online" : "is-offline"}`}>
      <span className="ids-dot" aria-hidden="true" />
      <div>
        <strong>{online ? "IDS running" : "IDS unreachable"}</strong>
        {online ? (
          <span>
            {data.mode === "live" ? `Live on ${data.source}` : `Replay of ${data.source}`} · {data.model}
            <br />
            IPS {data.ips_enabled ? "on" : "off"} · up {formatDuration(data.now - data.started)}
          </span>
        ) : (
          <span>{error ? "Start the IDS with --api" : "Connecting…"}</span>
        )}
      </div>
    </div>
  );
}

function Layout({ children }) {
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <ActivityIcon />
          <div>
            <strong>ML-IDPS</strong>
            <span>PCAP anomaly detection</span>
          </div>
        </div>
        <nav>
          {LINKS.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end} className={({ isActive }) => (isActive ? "active" : "")}>
              <Icon />
              {label}
            </NavLink>
          ))}
        </nav>
        <IdsIndicator />
      </aside>
      <main className="content">{children}</main>
    </div>
  );
}

export default Layout;
