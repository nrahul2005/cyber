from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file="backend/.env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "AI-Powered Secure File Encryption and Intrusion Detection System"
    secret_key: str = "change-this-in-production"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 30
    refresh_token_days: int = 7

    database_url: str = f"sqlite:///{(BASE_DIR / 'database' / 'cyber_security.db').as_posix()}"

    admin_username: str = "admin"
    admin_email: str = "admin@example.com"
    admin_password: str = "Admin@12345"

    rsa_private_key_path: str = str(BASE_DIR / "backend" / "keys" / "rsa_private.pem")
    rsa_public_key_path: str = str(BASE_DIR / "backend" / "keys" / "rsa_public.pem")

    encrypted_storage: str = str(BASE_DIR / "backend" / "storage" / "encrypted")
    original_storage: str = str(BASE_DIR / "backend" / "storage" / "original")
    decrypted_storage: str = str(BASE_DIR / "backend" / "storage" / "decrypted")
    honeypot_storage: str = str(BASE_DIR / "backend" / "storage" / "honeypot")
    export_storage: str = str(BASE_DIR / "backend" / "storage" / "exports")
    backup_storage: str = str(BASE_DIR / "backend" / "storage" / "backups")
    model_storage: str = str(BASE_DIR / "backend" / "storage" / "models")

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_pass: str = ""
    alert_from_email: str = ""
    alert_to_email: str = ""

    geoip_timeout_seconds: float = 2.0
    risk_alert_threshold: int = 70
    allowed_countries: str = "US,CA"
    cors_origins: str = "http://localhost:5173"
    login_rate_limit_per_5m: int = 10
    lockout_threshold: int = 5
    lockout_minutes: int = 30
    backup_retention_days: int = 14
    scheduler_enabled: bool = True

    @property
    def allowed_country_list(self) -> List[str]:
        return [x.strip().upper() for x in self.allowed_countries.split(",") if x.strip()]

    @property
    def cors_origin_list(self) -> List[str]:
        return [x.strip() for x in self.cors_origins.split(",") if x.strip()]


settings = Settings()
