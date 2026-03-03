import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import FilesTable from "../components/FilesTable";
import UploadForm from "../components/UploadForm";
import { useAuth } from "../context/AuthContext";
import { api } from "../services/api";

export default function DashboardPage() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [files, setFiles] = useState([]);
  const [sessions, setSessions] = useState([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [pwdForm, setPwdForm] = useState({ current_password: "", new_password: "" });

  const loadFiles = async () => {
    const res = await api.get("/api/files");
    setFiles(res.data);
  };

  const loadSessions = async () => {
    const res = await api.get("/api/auth/sessions");
    setSessions(res.data);
  };

  useEffect(() => {
    loadFiles().catch(() => setError("Could not load encrypted files."));
    loadSessions().catch(() => setError("Could not load active sessions."));
  }, []);

  const handleUpload = async (file, password) => {
    setBusy(true);
    setMessage("");
    setError("");
    const formData = new FormData();
    formData.append("file", file);
    formData.append("password", password);
    try {
      await api.post("/api/files/upload", formData, {
        headers: { "Content-Type": "multipart/form-data" }
      });
      await loadFiles();
      setMessage("File encrypted and stored successfully.");
    } catch (err) {
      setError(err.response?.data?.detail || "Upload failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleDecrypt = async (fileId, password) => {
    if (!password) {
      setError("Enter a password before decryption.");
      return;
    }
    setError("");
    try {
      const response = await api.post(
        `/api/files/${fileId}/decrypt`,
        { password },
        { responseType: "blob" }
      );
      const blob = new Blob([response.data]);
      const contentDisposition = response.headers["content-disposition"];
      const match = /filename=\"?([^"]+)\"?/i.exec(contentDisposition || "");
      const filename = match?.[1] || `decrypted-${fileId}`;
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
      setMessage("File decrypted and downloaded.");
    } catch (err) {
      setError(err.response?.data?.detail || "Decryption failed.");
    }
  };

  const handleDelete = async (fileId) => {
    setError("");
    try {
      await api.delete(`/api/files/${fileId}`);
      await loadFiles();
    } catch (err) {
      setError(err.response?.data?.detail || "Delete failed.");
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setError("");
    setMessage("");
    try {
      const res = await api.post("/api/auth/change-password", pwdForm);
      setMessage(`Password changed. Revoked sessions: ${res.data.revoked_sessions}`);
      setPwdForm({ current_password: "", new_password: "" });
      await loadSessions();
    } catch (err) {
      setError(err.response?.data?.detail || "Password change failed.");
    }
  };

  const handleRevokeAllSessions = async () => {
    setError("");
    try {
      await api.post("/api/auth/sessions/revoke-all");
      await loadSessions();
      setMessage("All active sessions revoked.");
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to revoke sessions.");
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
          <h1>User Security Dashboard</h1>
          <p>Welcome {user?.username}. Encrypt files and monitor secure access.</p>
        </div>
        <div className="inline-actions">
          {user?.role === "admin" && <button onClick={() => navigate("/admin")}>Admin Console</button>}
          <button onClick={handleLogout}>Logout</button>
        </div>
      </header>

      {message && <p className="success">{message}</p>}
      {error && <p className="error">{error}</p>}

      <section className="grid-two">
        <UploadForm onUpload={handleUpload} busy={busy} />
        <div className="panel">
          <h3>Security Notes</h3>
          <ul className="note-list">
            <li>Files are encrypted with AES-256 and stored as .enc blobs.</li>
            <li>AES key is wrapped using both RSA and password-derived protection.</li>
            <li>Failed decryption attempts are logged for intrusion analytics.</li>
          </ul>
        </div>
      </section>

      <section className="grid-two">
        <div className="panel">
          <h3>Password Change</h3>
          <form onSubmit={handleChangePassword} className="inline-form">
            <input
              type="password"
              placeholder="Current password"
              value={pwdForm.current_password}
              onChange={(e) => setPwdForm((prev) => ({ ...prev, current_password: e.target.value }))}
            />
            <input
              type="password"
              placeholder="New password"
              value={pwdForm.new_password}
              onChange={(e) => setPwdForm((prev) => ({ ...prev, new_password: e.target.value }))}
            />
            <button type="submit">Update Password</button>
          </form>
        </div>
        <div className="panel">
          <h3>Active Sessions</h3>
          <button onClick={handleRevokeAllSessions}>Logout All Sessions</button>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>IP</th>
                  <th>Device</th>
                  <th>Created</th>
                  <th>Expires</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((session) => (
                  <tr key={session.token_jti}>
                    <td>{session.ip}</td>
                    <td>{session.device_info.slice(0, 40)}</td>
                    <td>{new Date(session.created_at).toLocaleString()}</td>
                    <td>{new Date(session.expires_at).toLocaleString()}</td>
                  </tr>
                ))}
                {sessions.length === 0 && (
                  <tr>
                    <td colSpan={4}>No active sessions.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <FilesTable files={files} onDecrypt={handleDecrypt} onDelete={handleDelete} />
    </main>
  );
}
