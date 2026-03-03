from datetime import datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class SecurityConfig(Base):
    __tablename__ = "security_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    risk_alert_threshold: Mapped[int] = mapped_column(Integer, default=70, nullable=False)
    lockout_threshold: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    lockout_minutes: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    login_rate_limit_per_5m: Mapped[int] = mapped_column(Integer, default=10, nullable=False)
    allowed_countries: Mapped[str] = mapped_column(String(255), default="US,CA", nullable=False)
    backup_retention_days: Mapped[int] = mapped_column(Integer, default=14, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

