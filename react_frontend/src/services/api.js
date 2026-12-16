// The dashboard is served by the IDS itself (same origin), so API paths are relative.
// During development (npm run dev on Windows), vite.config.js proxies /api to the IDS.
async function request(path, options) {
  const res = await fetch(path, options);
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
  return body;
}

export const getStatus = () => request("/api/status");
export const getTimeline = (seconds) => request(`/api/timeline?seconds=${seconds}`);
export const getAlerts = ({ limit = 200, label = "" } = {}) =>
  request(`/api/alerts?limit=${limit}${label ? `&label=${encodeURIComponent(label)}` : ""}`);
export const getBlocked = () => request("/api/blocked");
export const unblockIp = (ip) =>
  request("/api/unblock", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip }),
  });
