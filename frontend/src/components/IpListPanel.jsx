export default function IpListPanel({ ipList, integrity }) {
  return (
    <div className="panel">
      <h3>IP Address List</h3>
      <p className={integrity?.valid ? "success" : "error"}>
        Log Integrity: {integrity?.valid ? "Valid" : "Failed"} {integrity?.message ? `- ${integrity.message}` : ""}
      </p>
      <ul className="ip-list">
        {ipList.map((item) => (
          <li key={item.ip_address}>{item.ip_address}</li>
        ))}
      </ul>
    </div>
  );
}

