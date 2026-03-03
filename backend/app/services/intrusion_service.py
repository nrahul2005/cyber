from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from intrusion_detection.monitor import IntrusionMonitor


def log_security_event(
    db: Session,
    *,
    event_type: str,
    status: str,
    public_ip: str,
    local_ip: str,
    device_info: str,
    details: Dict[str, Any],
    user_id: Optional[int] = None,
    base_threat: float = 0.0,
):
    monitor = IntrusionMonitor(db)
    return monitor.log_event(
        event_type=event_type,
        status=status,
        public_ip=public_ip,
        local_ip=local_ip,
        device_info=device_info,
        details=details,
        user_id=user_id,
        base_threat=base_threat,
    )

