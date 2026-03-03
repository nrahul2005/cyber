import {
  CategoryScale,
  Chart as ChartJS,
  Legend,
  LineElement,
  LinearScale,
  PointElement,
  Title,
  Tooltip
} from "chart.js";
import { Line } from "react-chartjs-2";

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Title, Tooltip, Legend);

export default function ThreatChart({ points }) {
  const data = {
    labels: points.map((p) => p.day),
    datasets: [
      {
        label: "Average Risk Score",
        data: points.map((p) => Number(p.avg_risk_score.toFixed(2))),
        borderColor: "#ff7b54",
        backgroundColor: "rgba(255,123,84,0.25)",
        tension: 0.35,
        fill: true
      }
    ]
  };

  const options = {
    responsive: true,
    plugins: {
      legend: { display: true },
      title: { display: true, text: "Threat Score Trend" }
    },
    scales: {
      y: {
        beginAtZero: true,
        max: 100
      }
    }
  };

  return (
    <div className="panel">
      <Line options={options} data={data} />
    </div>
  );
}

