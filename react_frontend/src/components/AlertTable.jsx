import { formatDateTime, formatNumber, formatTime } from "../constants";
import { ActionBadge, ClassBadge } from "./ClassBadge";

function AlertTable({ alerts, fullDate = false, empty = "No alert: no attack detected." }) {
  if (!alerts.length) return <div className="empty-state">✅ {empty}</div>;
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Attack</th>
            <th>Attacker</th>
            <th>Target</th>
            <th className="num">Confidence</th>
            <th className="num">Flows (10 s)</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((a) => (
            <tr key={a.id}>
              <td className="mono">{fullDate ? formatDateTime(a.time) : formatTime(a.time)}</td>
              <td><ClassBadge label={a.label} /></td>
              <td className="mono">{a.src_ip}</td>
              <td className="mono">{a.dst_ip}</td>
              <td className="num">{(a.confidence * 100).toFixed(1)}%</td>
              <td className="num">{formatNumber(a.flows)}</td>
              <td><ActionBadge action={a.action} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default AlertTable;
