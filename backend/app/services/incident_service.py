from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy.orm import Session

from backend.app.models.incident import Incident


def create_incident(
    db: Session,
    *,
    title: str,
    severity: str,
    summary: str,
    source_ip: Optional[str] = None,
    related_log_id: Optional[int] = None,
    assigned_to: Optional[str] = None,
) -> Incident:
    incident = Incident(
        title=title,
        severity=severity,
        status="open",
        source_ip=source_ip,
        related_log_id=related_log_id,
        summary=summary,
        assigned_to=assigned_to,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


def create_incident_if_needed(
    db: Session,
    *,
    risk_score: float,
    event_type: str,
    status: str,
    source_ip: str,
    related_log_id: int,
    summary: str,
    threshold: int,
) -> Optional[Incident]:
    if risk_score < threshold and event_type != "honeypot_access":
        return None

    since = datetime.utcnow() - timedelta(hours=1)
    existing = (
        db.query(Incident)
        .filter(
            Incident.source_ip == source_ip,
            Incident.status.in_(["open", "investigating"]),
            Incident.created_at >= since,
        )
        .first()
    )
    if existing:
        return None

    severity = "critical" if risk_score >= 90 or event_type == "honeypot_access" else "high"
    return create_incident(
        db,
        title=f"{event_type} detected from {source_ip}",
        severity=severity,
        summary=f"{summary}\nstatus={status}\nrisk={risk_score:.2f}",
        source_ip=source_ip,
        related_log_id=related_log_id,
    )

