import threading
from pathlib import Path
from typing import List

import numpy as np
from joblib import dump, load
from sklearn.ensemble import IsolationForest


class IsolationForestRiskScorer:
    def __init__(self, contamination: float = 0.08, random_state: int = 42, model_path: str | None = None) -> None:
        self.contamination = contamination
        self.random_state = random_state
        self.model = self._build_model()
        self.minimum_training_samples = 20
        self.lock = threading.Lock()
        self.model_path = Path(model_path) if model_path else None

    def _build_model(self) -> IsolationForest:
        return IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=100,
        )

    def set_model_path(self, path: str) -> None:
        self.model_path = Path(path)

    def load_if_available(self) -> bool:
        if not self.model_path or not self.model_path.exists():
            return False
        with self.lock:
            self.model = load(self.model_path)
        return True

    def train(self, historical_vectors: List[List[float]]) -> dict:
        if len(historical_vectors) < self.minimum_training_samples:
            return {"trained": False, "sample_count": len(historical_vectors), "reason": "insufficient_samples"}

        x_train = np.array(historical_vectors, dtype=float)
        model = self._build_model()
        model.fit(x_train)
        with self.lock:
            self.model = model
            if self.model_path:
                self.model_path.parent.mkdir(parents=True, exist_ok=True)
                dump(self.model, self.model_path)

        return {"trained": True, "sample_count": len(historical_vectors)}

    def score(self, event_vector: List[float], historical_vectors: List[List[float]]) -> float:
        model_ready = len(historical_vectors) >= self.minimum_training_samples
        if len(historical_vectors) < self.minimum_training_samples:
            # Stable fallback when there is not enough data for ML fitting.
            failed = event_vector[0]
            honeypot = event_vector[1]
            unusual_country = event_vector[2]
            threat_delta = event_vector[3]
            frequency = event_vector[5]
            risk = (failed * 20) + (honeypot * 40) + (unusual_country * 15) + (threat_delta * 1.5) + (frequency * 10)
            return float(max(0, min(100, risk)))

        if model_ready:
            if self.model_path and not self.model_path.exists():
                self.train(historical_vectors)
            elif not self.model_path:
                # In-memory mode: fit quickly on current historical window.
                self.train(historical_vectors)

        x_event = np.array([event_vector], dtype=float)
        # IsolationForest decision_function: higher values mean less anomalous.
        with self.lock:
            score = float(self.model.decision_function(x_event)[0])
        mapped_risk = (0.5 - score) * 100
        return float(max(0, min(100, mapped_risk)))


scorer = IsolationForestRiskScorer()
