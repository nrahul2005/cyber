from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base


class ThreatProfile(Base):
    __tablename__ = "threat_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    source_ip: Mapped[str] = mapped_column(String(100), nullable=False, unique=True, index=True)
    total_threat_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    last_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    last_event_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="threat_profiles")

