import json
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.core.emailer import send_security_alert
from backend.app.core.geoip import country_from_ip
from backend.app.core.hash_chain import GENESIS_HASH, compute_hash
from backend.app.models.access_log import AccessLog
from backend.app.models.threat_profile import ThreatProfile
from backend.app.services.incident_service import create_incident_if_needed
from backend.app.services.security_policy_service import allowed_country_list, get_security_config
from models.anomaly_model import scorer


class IntrusionMonitor:
    def __init__(self, db: Session):
        self.db = db

    def _current_frequency(self, source_ip: str) -> float:
        since = datetime.utcnow() - timedelta(hours=1)
        count = (
            self.db.query(AccessLog)
            .filter(AccessLog.public_ip == source_ip, AccessLog.timestamp >= since)
            .count()
        )
        return min(10.0, count / 5.0)

    def _historical_vectors(self, source_ip: str, limit: int = 500) -> list[list[float]]:
        logs = (
            self.db.query(AccessLog)
            .filter(AccessLog.public_ip == source_ip)
            .order_by(desc(AccessLog.timestamp))
            .limit(limit)
            .all()
        )
        vectors = []
        for log in logs:
            detail = {}
            try:
                detail = json.loads(log.details or "{}")
            except Exception:
                detail = {}
            vectors.append(
                [
                    1.0 if log.status == "failed" else 0.0,
                    1.0 if log.event_type == "honeypot_access" else 0.0,
                    1.0 if detail.get("unusual_country", False) else 0.0,
                    float(log.threat_delta or 0),
                    float(log.timestamp.hour if log.timestamp else 0),
                    self._current_frequency(log.public_ip),
                ]
            )
        return vectors

    def _next_hash_pair(self, payload: Dict[str, Any]) -> tuple[str, str]:
        previous_log = self.db.query(AccessLog).order_by(desc(AccessLog.id)).first()
        previous_hash = previous_log.current_hash if previous_log else GENESIS_HASH
        current_hash = compute_hash(previous_hash, payload)
        return previous_hash, current_hash

    def _update_profile(self, source_ip: str, user_id: Optional[int], threat_delta: float, risk_score: float) -> None:
        profile = self.db.query(ThreatProfile).filter(ThreatProfile.source_ip == source_ip).first()
        if not profile:
            profile = ThreatProfile(
                user_id=user_id,
                source_ip=source_ip,
                total_threat_score=0.0,
                last_risk_score=0.0,
            )
            self.db.add(profile)

        profile.total_threat_score += float(threat_delta)
        profile.last_risk_score = float(risk_score)
        profile.last_event_at = datetime.utcnow()

    def log_event(
        self,
        *,
        event_type: str,
        status: str,
        public_ip: str,
        local_ip: str,
        device_info: str,
        details: Dict[str, Any],
        user_id: Optional[int] = None,
        base_threat: float = 0.0,
    ) -> AccessLog:
        config = get_security_config(self.db)
        country = country_from_ip(public_ip) or "Unknown"
        unusual_country = country != "Unknown" and country not in allowed_country_list(config)

        # Deterministic rule-based risk increments.
        threat_delta = float(base_threat)
        if status == "failed":
            threat_delta += 15
        if unusual_country:
            threat_delta += 20
        if event_type == "honeypot_access":
            threat_delta += 45

        details = dict(details or {})
        details["unusual_country"] = unusual_country
        details["country"] = country

        event_hour = float(datetime.utcnow().hour)
        frequency = self._current_frequency(public_ip)
        vector = [
            1.0 if status == "failed" else 0.0,
            1.0 if event_type == "honeypot_access" else 0.0,
            1.0 if unusual_country else 0.0,
            threat_delta,
            event_hour,
            frequency,
        ]
        historical = self._historical_vectors(public_ip)
        ml_risk = scorer.score(vector, historical)
        rule_risk = min(100.0, threat_delta * 2.0)
        # Blend deterministic policy with Isolation Forest anomaly estimate.
        risk_score = min(100.0, (0.6 * rule_risk) + (0.4 * ml_risk))

        event_time = datetime.utcnow()
        previous_log = self.db.query(AccessLog).order_by(desc(AccessLog.id)).first()
        previous_hash = previous_log.current_hash if previous_log else GENESIS_HASH

        log = AccessLog(
            user_id=user_id,
            event_type=event_type,
            status=status,
            public_ip=public_ip,
            local_ip=local_ip,
            country=country,
            device_info=device_info,
            details=json.dumps(details),
            threat_delta=threat_delta,
            risk_score=risk_score,
            timestamp=event_time,
            previous_hash=previous_hash,
            current_hash=compute_hash(previous_hash, {"seed": f"pending-{event_time.isoformat()}-{public_ip}"}),
        )
        self.db.add(log)
        self.db.flush()

        payload = {
            "id": log.id,
            "user_id": user_id,
            "event_type": event_type,
            "status": status,
            "public_ip": public_ip,
            "local_ip": local_ip,
            "country": country,
            "device_info": device_info,
            "details": json.dumps(details),
            "threat_delta": threat_delta,
            "risk_score": risk_score,
            "timestamp": event_time.isoformat(),
        }
        log.current_hash = compute_hash(previous_hash, payload)

        self._update_profile(public_ip, user_id, threat_delta, risk_score)
        self.db.commit()
        self.db.refresh(log)

        create_incident_if_needed(
            self.db,
            risk_score=risk_score,
            event_type=event_type,
            status=status,
            source_ip=public_ip,
            related_log_id=log.id,
            summary=f"Auto-created from {event_type}",
            threshold=config.risk_alert_threshold,
        )

        if unusual_country:
            send_security_alert(
                "[ALERT] Unusual country access detected",
                (
                    f"Event: {event_type}\n"
                    f"Status: {status}\n"
                    f"Public IP: {public_ip}\n"
                    f"Country: {country}\n"
                    f"Risk score: {risk_score:.2f}\n"
                    f"Timestamp (UTC): {log.timestamp.isoformat()}"
                ),
            )

        # Alerts are best-effort; failures are swallowed by email helper.
        if risk_score >= config.risk_alert_threshold:
            alert_subject = f"[ALERT] High-risk {event_type} detected"
            alert_body = (
                f"Risk score: {risk_score:.2f}\n"
                f"Event: {event_type}\n"
                f"Status: {status}\n"
                f"Public IP: {public_ip}\n"
                f"Country: {country}\n"
                f"Device: {device_info}\n"
                f"Timestamp (UTC): {log.timestamp.isoformat()}"
            )
            send_security_alert(alert_subject, alert_body)

        return log
