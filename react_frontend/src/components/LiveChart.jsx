import { useEffect, useMemo, useRef, useState } from "react";
import { CLASSES, formatNumber, formatTime } from "../constants";

const HEIGHT = 260;
const PAD = { top: 12, right: 16, bottom: 28, left: 48 };

function niceMax(v) {
  if (v <= 5) return 5;
  const p = 10 ** Math.floor(Math.log10(v));
  const m = [1, 2, 2.5, 5, 10].find((s) => s * p >= v);
  return m * p;
}

function useWidth(ref) {
  const [width, setWidth] = useState(800);
  useEffect(() => {
    if (!ref.current) return;
    const ro = new ResizeObserver(([e]) => setWidth(Math.max(320, e.contentRect.width)));
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, [ref]);
  return width;
}

/** Flows per second for each class: one 2px line per class, crosshair + tooltip on hover. */
function LiveChart({ points }) {
  const wrapRef = useRef(null);
  const width = useWidth(wrapRef);
  const [hidden, setHidden] = useState(() => new Set());
  const [hover, setHover] = useState(null);
  const [showTable, setShowTable] = useState(false);

  const shown = CLASSES.filter((c) => !hidden.has(c.key));
  const totals = useMemo(
    () => Object.fromEntries(CLASSES.map((c) => [c.key, points.reduce((s, p) => s + (p[c.key] || 0), 0)])),
    [points],
  );

  const innerW = width - PAD.left - PAD.right;
  const innerH = HEIGHT - PAD.top - PAD.bottom;
  const maxY = niceMax(Math.max(1, ...points.flatMap((p) => shown.map((c) => p[c.key] || 0))));
  const n = Math.max(points.length - 1, 1);
  const x = (i) => PAD.left + (i / n) * innerW;
  const y = (v) => PAD.top + innerH - (v / maxY) * innerH;
  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((f) => f * maxY);
  const xTicks = points.map((p, i) => [p, i]).filter(([p]) => p.t % 60 === 0);

  const path = (key) => points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(p[key] || 0).toFixed(1)}`).join("");

  function onMove(e) {
    const rect = e.currentTarget.getBoundingClientRect();
    const i = Math.round(((e.clientX - rect.left - PAD.left) / innerW) * n);
    setHover(i >= 0 && i < points.length ? i : null);
  }

  function toggle(key) {
    setHidden((h) => {
      const next = new Set(h);
      next.has(key) ? next.delete(key) : next.add(key);
      return next;
    });
  }

  const hp = hover != null ? points[hover] : null;
  const tipLeft = hover != null && x(hover) > width - 190;

  return (
    <div className="chart" ref={wrapRef}>
      <div className="chart-toolbar">
        <div className="legend" role="group" aria-label="Classes (click to hide or show)">
          {CLASSES.map((c) => (
            <button
              key={c.key}
              type="button"
              className={`legend-item ${hidden.has(c.key) ? "is-off" : ""}`}
              onClick={() => toggle(c.key)}
              aria-pressed={!hidden.has(c.key)}
            >
              <span className="legend-swatch" style={{ background: c.color }} />
              {c.label}
              <span className="legend-total">{formatNumber(totals[c.key])}</span>
            </button>
          ))}
        </div>
        <button type="button" className="link-button" onClick={() => setShowTable((s) => !s)}>
          {showTable ? "Show chart" : "Show as table"}
        </button>
      </div>

      {showTable ? (
        <ChartTable points={points} />
      ) : (
        <div className="chart-plot">
          <svg width={width} height={HEIGHT} onMouseMove={onMove} onMouseLeave={() => setHover(null)}
               role="img" aria-label="Classified flows per second, by class">
            {yTicks.map((v) => (
              <g key={v}>
                <line x1={PAD.left} x2={width - PAD.right} y1={y(v)} y2={y(v)}
                      className={v === 0 ? "chart-baseline" : "chart-grid"} />
                <text x={PAD.left - 8} y={y(v)} className="chart-tick" textAnchor="end" dominantBaseline="middle">
                  {formatNumber(Math.round(v))}
                </text>
              </g>
            ))}
            {xTicks.map(([p, i]) => (
              <text key={p.t} x={x(i)} y={HEIGHT - 8} className="chart-tick" textAnchor="middle">
                {formatTime(p.t).slice(0, 5)}
              </text>
            ))}
            {shown.map((c) => (
              <path key={c.key} d={path(c.key)} fill="none" stroke={c.color} strokeWidth="2"
                    strokeLinejoin="round" strokeLinecap="round" />
            ))}
            {hp && (
              <g>
                <line x1={x(hover)} x2={x(hover)} y1={PAD.top} y2={PAD.top + innerH} className="chart-crosshair" />
                {shown.map((c) => (
                  <circle key={c.key} cx={x(hover)} cy={y(hp[c.key] || 0)} r="4.5" fill={c.color}
                          stroke="var(--bg-card)" strokeWidth="2" />
                ))}
              </g>
            )}
          </svg>
          {hp && (
            <div className="chart-tooltip" style={{ left: tipLeft ? x(hover) - 180 : x(hover) + 12 }}>
              <strong>{formatTime(hp.t)}</strong>
              {shown.map((c) => (
                <div key={c.key} className="tooltip-row">
                  <span className="legend-swatch" style={{ background: c.color }} />
                  <span>{c.label}</span>
                  <span className="num">{formatNumber(hp[c.key] || 0)}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/** Table view of the chart: totals per 10-second slot, most recent first. */
function ChartTable({ points }) {
  const rows = [];
  for (let i = points.length - 1; i >= 0; i -= 10) {
    const slot = points.slice(Math.max(0, i - 9), i + 1);
    const row = { t: slot[0].t };
    CLASSES.forEach((c) => (row[c.key] = slot.reduce((s, p) => s + (p[c.key] || 0), 0)));
    rows.push(row);
  }
  return (
    <div className="table-wrap chart-table">
      <table className="data-table">
        <thead>
          <tr>
            <th>From</th>
            {CLASSES.map((c) => <th key={c.key} className="num">{c.label}</th>)}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.t}>
              <td className="mono">{formatTime(r.t)}</td>
              {CLASSES.map((c) => <td key={c.key} className="num">{formatNumber(r[c.key])}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default LiveChart;
