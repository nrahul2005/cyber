import hashlib
import json
from typing import Any, Dict, Iterable, Tuple


GENESIS_HASH = "0" * 64


def compute_hash(previous_hash: str, payload: Dict[str, Any]) -> str:
    normalized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(f"{previous_hash}|{normalized}".encode("utf-8")).hexdigest()
    return digest


def verify_log_chain(logs: Iterable[Any]) -> Tuple[bool, str]:
    expected_previous = GENESIS_HASH

    for log in logs:
        payload = {
            "id": log.id,
            "user_id": log.user_id,
            "event_type": log.event_type,
            "status": log.status,
            "public_ip": log.public_ip,
            "local_ip": log.local_ip,
            "country": log.country,
            "device_info": log.device_info,
            "details": log.details,
            "threat_delta": float(log.threat_delta or 0),
            "risk_score": float(log.risk_score or 0),
            "timestamp": log.timestamp.isoformat() if log.timestamp else None,
        }
        if log.previous_hash != expected_previous:
            return False, f"Hash chain broken at log {log.id}: previous hash mismatch."

        calculated = compute_hash(log.previous_hash, payload)
        if calculated != log.current_hash:
            return False, f"Hash chain broken at log {log.id}: current hash mismatch."
        expected_previous = log.current_hash

    return True, "Hash chain valid."

