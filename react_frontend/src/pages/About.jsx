import { useStatus } from "../context/StatusContext";
import { CLASSES } from "../constants";
import { ClassBadge } from "../components/ClassBadge";

const STEPS = [
  ["Traffic", "Normal traffic and 3 attacks generated with Scapy (Kali → Ubuntu lab)."],
  ["Dataset", "Raw PCAP captures turned into a labeled CSV: one row per connection, 35 features."],
  ["Models", "6 supervised multiclass models compared: KNN, RF, DT, XGBoost, SVM, Naive Bayes."],
  ["IDS", "The best model classifies live traffic, sniffed with Scapy, connection by connection."],
  ["IPS", "Attackers are blocked automatically with iptables, then released after a delay."],
];

function About() {
  const { data } = useStatus();
  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>About</h1>
          <p>PCAP anomaly detection with machine learning: a real-time IDS and IPS written in Python.</p>
        </div>
      </header>

      <section className="panel">
        <h2>Pipeline</h2>
        <ol className="steps">
          {STEPS.map(([title, text]) => (
            <li key={title}><strong>{title}</strong><span>{text}</span></li>
          ))}
        </ol>
      </section>

      <section className="panel">
        <h2>Detected classes</h2>
        <div className="class-list">
          {CLASSES.map((c) => <ClassBadge key={c.key} label={c.key} />)}
        </div>
      </section>

      {data && (
        <section className="panel">
          <h2>Current settings</h2>
          <dl className="settings">
            <dt>Model</dt><dd>{data.model}</dd>
            <dt>Source</dt><dd>{data.mode === "live" ? `live capture on ${data.source}` : `replay of ${data.source}`}</dd>
            <dt>Alert rule</dt>
            <dd>≥ {data.min_flows} connections of the same attack in {data.window}s, mean confidence ≥ {Math.round(data.threshold * 100)}%</dd>
            <dt>IPS</dt><dd>{data.ips_enabled ? `on, blocks for ${data.ttl}s` : "off (alerts only)"}</dd>
            <dt>Never blocked</dt><dd className="mono">{data.whitelist.join(", ")}</dd>
          </dl>
        </section>
      )}
    </div>
  );
}

export default About;
