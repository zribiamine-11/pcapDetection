import { useState } from "react";
import { Link } from "react-router-dom";
import AlertTable from "../components/AlertTable";
import LiveChart from "../components/LiveChart";
import StatCard from "../components/StatCard";
import { useStatus } from "../context/StatusContext";
import usePoll from "../hooks/usePoll";
import { getAlerts, getTimeline } from "../services/api";
import { ATTACKS, formatNumber } from "../constants";

const RANGES = [
  { seconds: 60, label: "1 min" },
  { seconds: 300, label: "5 min" },
  { seconds: 900, label: "15 min" },
];

function Dashboard() {
  const { data: status, error } = useStatus();
  const [range, setRange] = useState(300);
  const timeline = usePoll(() => getTimeline(range), 2000, [range]);
  const alerts = usePoll(() => getAlerts({ limit: 8 }), 2000);

  const flows = status?.flows || {};
  const attackFlows = ATTACKS.reduce((s, c) => s + (flows[c.key] || 0), 0);

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>Live Dashboard</h1>
          <p>Every connection seen by the IDS is classified by the {status?.model || "ML"} model in real time.</p>
        </div>
      </header>

      {error && !status && (
        <div className="notice notice-danger">
          The IDS is not answering. On Ubuntu, start it with:
          <code>sudo .venv/bin/python -m ids.live_ids --iface ens37 --ips --ttl 60 --api</code>
        </div>
      )}

      <section className="stat-grid">
        <StatCard title="Packets analyzed" value={formatNumber(status?.packets)} />
        <StatCard title="Connections classified" value={formatNumber(status?.flows_total)}
                  hint={`${formatNumber(flows.Normal)} normal · ${formatNumber(attackFlows)} attack`} />
        <StatCard title="Alerts" value={formatNumber(status?.alerts_session)} hint="since the IDS started"
                  tone={status?.alerts_session ? "warning" : undefined} />
        <StatCard title="IPs blocked now" value={status?.ips_enabled ? formatNumber(status.blocked_now) : "IPS off"}
                  hint={status?.ips_enabled ? `auto-unblock after ${status.ttl}s` : "start the IDS with --ips"}
                  tone={status?.blocked_now ? "danger" : undefined} />
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2>Connections per second, by class</h2>
            <p>Click a class to hide it, e.g. hide SYN Flood to see the normal traffic.</p>
          </div>
          <div className="segmented" role="group" aria-label="Time range">
            {RANGES.map((r) => (
              <button key={r.seconds} type="button" className={range === r.seconds ? "active" : ""}
                      onClick={() => setRange(r.seconds)}>
                {r.label}
              </button>
            ))}
          </div>
        </div>
        {timeline.data ? <LiveChart points={timeline.data.points} /> : <div className="empty-state">Loading…</div>}
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2>Latest alerts</h2>
          <Link to="/alerts" className="link-button">All alerts →</Link>
        </div>
        <AlertTable alerts={alerts.data?.alerts || []} />
      </section>
    </div>
  );
}

export default Dashboard;
