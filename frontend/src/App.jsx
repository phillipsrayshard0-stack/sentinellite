import {useEffect, useState, } from "react";

const API_URL = import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000";
const API_KEY = import.meta.env.VITE_API_KEY;

async function fetchJson(path) {
  const response = await fetch(`${API_URL}${path}`, {
    headers: {"X-API-KEY": API_KEY },
  });
  if (!response.ok) {
    throw new Error(`${response.status} ${response.statusText}`);
  }
  return response.json();
}

function StatCard({ label, value, tone }) {
  return (
    <div className={`card ${tone ?? ""}`}>
      <div className="card-value">{value}</div>
      <div className="card-label">{label}</div>
    </div>
  );
}

function SeverityBadge({ severity }) {
  return <span className={`badge ${severity}`}>{severity}</span>;
}

function mitreLink(id) {
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}

function AlertsTable({ alerts }) {
  if (alerts.length === 0) {
    return <p className="empty">No alerts yet. All quiet. ✅</p>;
  }

  return (
    <table className="alerts">
      <thead>
        <tr>
          <th>Severity</th>
          <th>Rule</th>
          <th>MITRE</th>
          <th>Source IP</th>
          <th>User</th>
          <th>Details</th>
          <th>Last seen</th>
        </tr>
      </thead>
      <tbody>
        {alerts.map((a) => (
          <tr key={a.id}>
            <td><SeverityBadge severity={a.severity} /></td>
            <td>{a.rule}</td>
            <td>
              <a href={mitreLink(a.mitre)} target="_blank" rel="noreferrer">
                {a.mitre}
              </a>
            </td>
            <td className="mono">{a.src_ip ?? "-"}</td>
            <td>{a.user ?? "-"}</td>
            <td className="mono">{a.command ?? `${a.count} failed logins`}</td>
            <td>{new Date(a.last_seen).toLocaleString()}</td>
          </tr>
      ))}
    </tbody>
    </table>
  );
}

export default function App() {
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    async function load() {
   try {
      const [statsData, alertsData] = await Promise.all([
        fetchJson("/stats"),
        fetchJson("/alerts"),
      ]);
      setStats(statsData);
      setAlerts(alertsData);
      setError(null);
    } catch (err) {
      setError(err.message);
    }
  }
  
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, []);
  
  return (
    <div className="page">
      <header>
        <h1>🛡️ SentinelLite</h1>
        <p className="subtitle">Mini SIEM dashboard · refreshes every 5 seconds</p>
      </header>

      {error && <div className="error">Can't reach the API: {error}</div>}
      
      {stats && (
        <section className="cards">
          <StatCard label="Events" value={stats.total_events} />
          <StatCard label="Alerts" value={stats.total_alerts} />
          <StatCard label="Critical" value={stats.alerts_by_severity.critical ?? 0} tone="critical" />
          <StatCard label="High" value={stats.alerts_by_severity.high ?? 0} tone="high" />
          <StatCard label="Medium" value={stats.alerts_by_severity.medium ?? 0} tone="medium" />
        </section>
      )}
      <h2>Alerts</h2>
      <AlertsTable alerts={alerts} />
    </div>
  );
}