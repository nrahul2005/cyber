import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import IpListPanel from "../components/IpListPanel";
import LogsTable from "../components/LogsTable";
import StatsCards from "../components/StatsCards";
import ThreatChart from "../components/ThreatChart";
import { useAuth } from "../context/AuthContext";
import { api } from "../services/api";

const incidentStatuses = ["open", "investigating", "contained", "closed"];

export default function AdminPage() {
  const { logout, user } = useAuth();
  const navigate = useNavigate();

  const [overview, setOverview] = useState(null);
  const [trend, setTrend] = useState([]);
  const [attackStats, setAttackStats] = useState([]);
  const [encryptedFiles, setEncryptedFiles] = useState([]);
  const [logs, setLogs] = useState([]);
  const [ipList, setIpList] = useState([]);
  const [integrity, setIntegrity] = useState(null);

  const [securityConfig, setSecurityConfig] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [mlStatus, setMlStatus] = useState(null);
  const [auditInfo, setAuditInfo] = useState(null);
  const [backups, setBackups] = useState([]);

  const [auditForm, setAuditForm] = useState({
    format: "json",
    from: new Date(Date.now() - 7 * 86400 * 1000).toISOString(),
    to: new Date().toISOString()
  });

  const [incidentForm, setIncidentForm] = useState({
    title: "Suspicious Access Investigation",
    severity: "high",
    summary: "Manual SOC incident for review.",
    source_ip: "",
    related_log_id: "",
    assigned_to: ""
  });

  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const loadDashboard = async () => {
    const [
      overviewRes,
      trendRes,
      statsRes,
      filesRes,
      logsRes,
      ipRes,
      integrityRes,
      securityRes,
      incidentRes,
      backupRes,
      mlRes
    ] = await Promise.all([
      api.get("/api/admin/overview"),
      api.get("/api/admin/threat-trend?days=30"),
      api.get("/api/admin/attack-stats"),
      api.get("/api/admin/encrypted-files"),
      api.get("/api/intrusion/logs?page=1&page_size=40"),
      api.get("/api/intrusion/ip-list"),
      api.get("/api/admin/log-integrity-check"),
      api.get("/api/admin/security-config"),
      api.get("/api/admin/incidents"),
      api.get("/api/admin/backup/list"),
      api.get("/api/admin/ml/status")
    ]);

    setOverview(overviewRes.data);
    setTrend(trendRes.data);
    setAttackStats(statsRes.data);
    setEncryptedFiles(filesRes.data);
    setLogs(logsRes.data);
    setIpList(ipRes.data);
    setIntegrity(integrityRes.data);
    setSecurityConfig(securityRes.data);
    setIncidents(incidentRes.data);
    setBackups(backupRes.data);
    setMlStatus(mlRes.data);
  };

  useEffect(() => {
    loadDashboard().catch((err) => {
      setError(err.response?.data?.detail || "Failed to load admin dashboard.");
    });
  }, []);

  const handleCreateHoneypot = async () => {
    setError("");
    try {
      await api.get("/api/honeypot/create");
      await loadDashboard();
      setMessage("Honeypot file created.");
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to create honeypot file.");
    }
  };

  const handleSaveSecurityConfig = async (e) => {
    e.preventDefault();
    setError("");
    try {
      await api.put("/api/admin/security-config", securityConfig);
      setMessage("Security policy updated.");
      await loadDashboard();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to update security policy.");
    }
  };

  const handleCreateIncident = async (e) => {
    e.preventDefault();
    setError("");
    try {
      await api.post("/api/admin/incidents", {
        ...incidentForm,
        related_log_id: incidentForm.related_log_id ? Number(incidentForm.related_log_id) : null
      });
      setMessage("Incident created.");
      await loadDashboard();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to create incident.");
    }
  };

  const handleIncidentStatusChange = async (incidentId, status) => {
    setError("");
    try {
      await api.patch(`/api/admin/incidents/${incidentId}`, { status });
      await loadDashboard();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to update incident.");
    }
  };

  const handleAuditExport = async (e) => {
    e.preventDefault();
    setError("");
    try {
      const res = await api.get(
        `/api/admin/audit/export?format=${auditForm.format}&from=${encodeURIComponent(
          auditForm.from
        )}&to=${encodeURIComponent(auditForm.to)}`
      );
      setAuditInfo(res.data);
      setMessage("Audit export generated.");
      await loadDashboard();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to export audit logs.");
    }
  };

  const handleCreateBackup = async () => {
    setError("");
    try {
      await api.post("/api/admin/backup/create");
      setMessage("Backup snapshot created.");
      await loadDashboard();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to create backup.");
    }
  };

  const handleRestoreBackup = async (snapshotId) => {
    setError("");
    try {
      const res = await api.post("/api/admin/backup/restore", { snapshot_id: snapshotId });
      setMessage(`Backup restored to: ${res.data.restore_path}`);
      await loadDashboard();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to restore backup.");
    }
  };

  const handleRetrain = async () => {
    setError("");
    try {
      await api.post("/api/admin/ml/retrain");
      setMessage("Manual retrain triggered.");
      await loadDashboard();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to retrain model.");
    }
  };

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  return (
    <main className="app-shell">
      <header className="topbar">
        <div>
          <h1>Admin Threat Command Center</h1>
          <p>Signed in as {user?.username}. SOC operations, security policy, and incident response.</p>
        </div>
        <div className="inline-actions">
          <button onClick={handleCreateHoneypot}>Create Honeypot</button>
          <button onClick={() => navigate("/dashboard")}>User View</button>
          <button onClick={handleLogout}>Logout</button>
        </div>
      </header>

      {message && <p className="success">{message}</p>}
      {error && <p className="error">{error}</p>}

      <StatsCards overview={overview} />

      <section className="grid-two">
        <ThreatChart points={trend} />
        <div className="panel">
          <h3>Attack Statistics</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Event Type</th>
                  <th>Status</th>
                  <th>Count</th>
                </tr>
              </thead>
              <tbody>
                {attackStats.map((stat, idx) => (
                  <tr key={`${stat.event_type}-${stat.status}-${idx}`}>
                    <td>{stat.event_type}</td>
                    <td>{stat.status}</td>
                    <td>{stat.count}</td>
                  </tr>
                ))}
                {attackStats.length === 0 && (
                  <tr>
                    <td colSpan={3}>No attack data recorded yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section className="grid-two">
        <IpListPanel ipList={ipList} integrity={integrity} />
        <div className="panel">
          <h3>ML Status</h3>
          <button onClick={handleRetrain}>Retrain Model</button>
          {mlStatus ? (
            <ul className="note-list">
              <li>Run Type: {mlStatus.run_type}</li>
              <li>Status: {mlStatus.status}</li>
              <li>Samples: {mlStatus.sample_count}</li>
              <li>Started: {new Date(mlStatus.started_at).toLocaleString()}</li>
              <li>
                Completed: {mlStatus.completed_at ? new Date(mlStatus.completed_at).toLocaleString() : "N/A"}
              </li>
            </ul>
          ) : (
            <p className="hint">No model runs yet.</p>
          )}
        </div>
      </section>

      <section className="grid-two">
        <div className="panel">
          <h3>Security Config</h3>
          {securityConfig && (
            <form className="inline-form" onSubmit={handleSaveSecurityConfig}>
              <input
                type="number"
                value={securityConfig.risk_alert_threshold}
                onChange={(e) =>
                  setSecurityConfig((prev) => ({ ...prev, risk_alert_threshold: Number(e.target.value) }))
                }
                placeholder="Risk alert threshold"
              />
              <input
                type="number"
                value={securityConfig.lockout_threshold}
                onChange={(e) =>
                  setSecurityConfig((prev) => ({ ...prev, lockout_threshold: Number(e.target.value) }))
                }
                placeholder="Lockout threshold"
              />
              <input
                type="number"
                value={securityConfig.lockout_minutes}
                onChange={(e) =>
                  setSecurityConfig((prev) => ({ ...prev, lockout_minutes: Number(e.target.value) }))
                }
                placeholder="Lockout minutes"
              />
              <input
                type="number"
                value={securityConfig.login_rate_limit_per_5m}
                onChange={(e) =>
                  setSecurityConfig((prev) => ({ ...prev, login_rate_limit_per_5m: Number(e.target.value) }))
                }
                placeholder="Rate limit per 5m"
              />
              <input
                value={securityConfig.allowed_countries}
                onChange={(e) => setSecurityConfig((prev) => ({ ...prev, allowed_countries: e.target.value }))}
                placeholder="Allowed countries (CSV)"
              />
              <input
                type="number"
                value={securityConfig.backup_retention_days}
                onChange={(e) =>
                  setSecurityConfig((prev) => ({ ...prev, backup_retention_days: Number(e.target.value) }))
                }
                placeholder="Backup retention days"
              />
              <button type="submit">Save Security Policy</button>
            </form>
          )}
        </div>
        <div className="panel">
          <h3>Audit Export</h3>
          <form className="inline-form" onSubmit={handleAuditExport}>
            <select value={auditForm.format} onChange={(e) => setAuditForm((prev) => ({ ...prev, format: e.target.value }))}>
              <option value="json">json</option>
              <option value="csv">csv</option>
            </select>
            <input
              type="datetime-local"
              value={auditForm.from.slice(0, 16)}
              onChange={(e) =>
                setAuditForm((prev) => ({ ...prev, from: new Date(e.target.value).toISOString() }))
              }
            />
            <input
              type="datetime-local"
              value={auditForm.to.slice(0, 16)}
              onChange={(e) => setAuditForm((prev) => ({ ...prev, to: new Date(e.target.value).toISOString() }))}
            />
            <button type="submit">Generate Export</button>
          </form>
          {auditInfo && (
            <ul className="note-list">
              <li>Export ID: {auditInfo.id}</li>
              <li>SHA-256: {auditInfo.sha256}</li>
              <li>
                <a href={`${import.meta.env.VITE_API_BASE_URL || "http://localhost:8000"}/api/admin/audit/export/${auditInfo.id}/download`} target="_blank" rel="noreferrer">
                  Download Export File
                </a>
              </li>
            </ul>
          )}
        </div>
      </section>

      <section className="grid-two">
        <div className="panel">
          <h3>Incidents</h3>
          <form className="inline-form" onSubmit={handleCreateIncident}>
            <input
              value={incidentForm.title}
              onChange={(e) => setIncidentForm((prev) => ({ ...prev, title: e.target.value }))}
              placeholder="Incident title"
            />
            <select
              value={incidentForm.severity}
              onChange={(e) => setIncidentForm((prev) => ({ ...prev, severity: e.target.value }))}
            >
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
            <input
              value={incidentForm.source_ip}
              onChange={(e) => setIncidentForm((prev) => ({ ...prev, source_ip: e.target.value }))}
              placeholder="Source IP (optional)"
            />
            <input
              value={incidentForm.related_log_id}
              onChange={(e) => setIncidentForm((prev) => ({ ...prev, related_log_id: e.target.value }))}
              placeholder="Related log id (optional)"
            />
            <input
              value={incidentForm.assigned_to}
              onChange={(e) => setIncidentForm((prev) => ({ ...prev, assigned_to: e.target.value }))}
              placeholder="Assigned to"
            />
            <textarea
              value={incidentForm.summary}
              onChange={(e) => setIncidentForm((prev) => ({ ...prev, summary: e.target.value }))}
              placeholder="Incident summary"
            />
            <button type="submit">Create Incident</button>
          </form>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>IP</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((incident) => (
                  <tr key={incident.id}>
                    <td>{incident.id}</td>
                    <td>{incident.title}</td>
                    <td>{incident.severity}</td>
                    <td>
                      <select
                        value={incident.status}
                        onChange={(e) => handleIncidentStatusChange(incident.id, e.target.value)}
                      >
                        {incidentStatuses.map((item) => (
                          <option key={item} value={item}>
                            {item}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td>{incident.source_ip || "-"}</td>
                    <td>{new Date(incident.updated_at).toLocaleString()}</td>
                  </tr>
                ))}
                {incidents.length === 0 && (
                  <tr>
                    <td colSpan={6}>No incidents.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel">
          <h3>Backup Management</h3>
          <button onClick={handleCreateBackup}>Create Backup Snapshot</button>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Created</th>
                  <th>SHA-256</th>
                  <th>Restore Tested</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {backups.map((item) => (
                  <tr key={item.id}>
                    <td>{item.snapshot_name}</td>
                    <td>{new Date(item.created_at).toLocaleString()}</td>
                    <td title={item.sha256}>{item.sha256.slice(0, 16)}...</td>
                    <td>{item.restore_tested ? "yes" : "no"}</td>
                    <td>
                      <button onClick={() => handleRestoreBackup(item.id)}>Restore</button>
                    </td>
                  </tr>
                ))}
                {backups.length === 0 && (
                  <tr>
                    <td colSpan={5}>No backups available.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <div className="panel">
        <h3>Encrypted Files (All Users)</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Owner</th>
                <th>Filename</th>
                <th>MIME</th>
                <th>Size</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {encryptedFiles.map((file) => (
                <tr key={file.id}>
                  <td>{file.owner_username}</td>
                  <td>{file.original_filename}</td>
                  <td>{file.mime_type}</td>
                  <td>{file.size_bytes}</td>
                  <td>{new Date(file.created_at).toLocaleString()}</td>
                </tr>
              ))}
              {encryptedFiles.length === 0 && (
                <tr>
                  <td colSpan={5}>No encrypted files found.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <LogsTable logs={logs} />
    </main>
  );
}

