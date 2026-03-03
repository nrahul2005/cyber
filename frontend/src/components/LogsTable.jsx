export default function LogsTable({ logs }) {
  return (
    <div className="panel">
      <h3>Access Logs</h3>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Event</th>
              <th>Status</th>
              <th>Public IP</th>
              <th>Country</th>
              <th>Risk</th>
              <th>Device</th>
            </tr>
          </thead>
          <tbody>
            {logs.map((log) => (
              <tr key={log.id}>
                <td>{new Date(log.timestamp).toLocaleString()}</td>
                <td>{log.event_type}</td>
                <td>
                  <span className={log.status === "failed" ? "chip danger-chip" : "chip"}>
                    {log.status}
                  </span>
                </td>
                <td>{log.public_ip}</td>
                <td>{log.country || "Unknown"}</td>
                <td>{Number(log.risk_score).toFixed(2)}</td>
                <td title={log.device_info}>{log.device_info.slice(0, 40)}</td>
              </tr>
            ))}
            {logs.length === 0 && (
              <tr>
                <td colSpan={7}>No logs available yet.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

