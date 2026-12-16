import { useState } from "react";
import { ClassBadge } from "../components/ClassBadge";
import usePoll from "../hooks/usePoll";
import { getBlocked, unblockIp } from "../services/api";
import { formatDuration, formatTime } from "../constants";

function Blocked() {
  const { data, error, refresh } = usePoll(getBlocked, 1000);
  const [busy, setBusy] = useState(null);
  const [message, setMessage] = useState(null);

  async function onUnblock(ip) {
    setBusy(ip);
    setMessage(null);
    try {
      await unblockIp(ip);
      setMessage({ tone: "success", text: `${ip} unblocked.` });
    } catch (e) {
      setMessage({ tone: "danger", text: `Could not unblock ${ip}: ${e.message}` });
    } finally {
      setBusy(null);
      refresh();
    }
  }

  const blocked = data?.blocked || [];

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>IPS · Blocked IPs</h1>
          <p>
            When the IDS raises an alert, the IPS drops every packet from the attacker with iptables.
            {data?.ips_enabled && ` Each block is released automatically ${data.ttl}s after the attacker's last alert.`}
          </p>
        </div>
      </header>

      {error && <div className="notice notice-danger">Could not load the IPS state: {error}</div>}
      {data && !data.ips_enabled && (
        <div className="notice notice-warning">
          The IPS is off: the IDS only raises alerts. Restart it with <code>--ips</code> to block attackers.
        </div>
      )}
      {message && <div className={`notice notice-${message.tone}`}>{message.text}</div>}

      <section className="panel">
        <div className="panel-header">
          <h2>Blocked right now ({blocked.length})</h2>
        </div>
        {blocked.length === 0 ? (
          <div className="empty-state">✅ No IP is blocked.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>IP address</th>
                  <th>Reason</th>
                  <th className="num">Confidence</th>
                  <th>Blocked at</th>
                  <th className="num">Time left</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {blocked.map((b) => (
                  <tr key={b.ip}>
                    <td className="mono">{b.ip}</td>
                    <td><ClassBadge label={b.label} /></td>
                    <td className="num">{(b.confidence * 100).toFixed(1)}%</td>
                    <td className="mono">{formatTime(b.since)}</td>
                    <td className="num">{formatDuration(b.remaining)}</td>
                    <td className="actions">
                      <button type="button" className="button button-danger" disabled={busy === b.ip}
                              onClick={() => onUnblock(b.ip)}>
                        {busy === b.ip ? "Unblocking…" : "Unblock"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

export default Blocked;
