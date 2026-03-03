from datetime import datetime
from typing import Optional

from pydantic import BaseModel


class AccessLogOut(BaseModel):
    id: int
    user_id: Optional[int]
    event_type: str
    status: str
    public_ip: str
    local_ip: str
    country: Optional[str]
    device_info: str
    details: str
    threat_delta: float
    risk_score: float
    timestamp: datetime
    previous_hash: str
    current_hash: str

    model_config = {"from_attributes": True}


class DistinctIpOut(BaseModel):
    ip_address: str

