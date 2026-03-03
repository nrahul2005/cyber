export default function StatsCards({ overview }) {
  const cards = [
    { label: "Users", value: overview?.total_users ?? 0 },
    { label: "Encrypted Files", value: overview?.total_encrypted_files ?? 0 },
    { label: "Events Logged", value: overview?.total_logs ?? 0 },
    { label: "Failed Events", value: overview?.failed_events ?? 0 },
    { label: "High Risk Events", value: overview?.high_risk_events ?? 0 }
  ];

  return (
    <div className="card-grid">
      {cards.map((card) => (
        <div key={card.label} className="metric-card">
          <span>{card.label}</span>
          <strong>{card.value}</strong>
        </div>
      ))}
    </div>
  );
}

