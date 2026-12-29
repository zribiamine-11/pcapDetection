import { useState } from "react";
import AlertTable from "../components/AlertTable";
import StatCard from "../components/StatCard";
import usePoll from "../hooks/usePoll";
import { getAlerts } from "../services/api";
import { ATTACKS, formatNumber } from "../constants";

function Alerts() {
  const [label, setLabel] = useState("");
  const { data, error } = usePoll(() => getAlerts({ limit: 500, label }), 3000, [label]);
  const totals = data?.totals || {};
  const actions = data?.actions || {};

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>Alerts</h1>
          <p>
            History of every alert (kept across IDS restarts). An alert is raised when at least 3 connections
            from the same IP are classified as the same attack within 10 s, with an average confidence ≥ 80%.
          </p>
        </div>
      </header>

      {error && <div className="notice notice-danger">Could not load the alerts: {error}</div>}

      <section className="stat-grid">
        <StatCard title="Total alerts" value={formatNumber(data?.total)} />
        {ATTACKS.map((c) => (
          <StatCard key={c.key} title={c.label} value={formatNumber(totals[c.key])} />
        ))}
        <StatCard title="Blocks by the IPS" value={formatNumber(actions.blocked)}
                  hint={`${formatNumber(actions.extended)} extensions`} />
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2>Alert history</h2>
          <div className="segmented" role="group" aria-label="Filter by attack">
            <button type="button" className={label === "" ? "active" : ""} onClick={() => setLabel("")}>All</button>
            {ATTACKS.map((c) => (
              <button key={c.key} type="button" className={label === c.key ? "active" : ""}
                      onClick={() => setLabel(c.key)}>
                {c.label}
              </button>
            ))}
          </div>
        </div>
        <AlertTable alerts={data?.alerts || []} fullDate
                    empty={label ? "No alert of this type." : "No alert yet."} />
        {data?.alerts?.length === 500 && <p className="muted">Showing the 500 most recent alerts.</p>}
      </section>
    </div>
  );
}

export default Alerts;
