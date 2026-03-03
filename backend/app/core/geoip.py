from typing import Optional

import requests

from backend.app.core.config import settings


def country_from_ip(ip_address: str) -> Optional[str]:
    if not ip_address:
        return None

    url = f"http://ip-api.com/json/{ip_address}"
    params = {"fields": "status,countryCode"}
    try:
        response = requests.get(url, params=params, timeout=settings.geoip_timeout_seconds)
        data = response.json()
        if data.get("status") == "success":
            return (data.get("countryCode") or "").upper() or None
        return None
    except Exception:
        return None

