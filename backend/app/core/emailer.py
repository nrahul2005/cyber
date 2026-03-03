import logging
import smtplib
from email.message import EmailMessage

from backend.app.core.config import settings


logger = logging.getLogger(__name__)


def send_security_alert(subject: str, body: str) -> bool:
    # Do not hard fail request processing if SMTP is not configured.
    if not settings.smtp_host or not settings.alert_to_email:
        logger.warning("SMTP not configured; security alert skipped.")
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.alert_from_email or settings.smtp_user or "security-alert@localhost"
    msg["To"] = settings.alert_to_email
    msg.set_content(body)

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
            server.starttls()
            if settings.smtp_user and settings.smtp_pass:
                server.login(settings.smtp_user, settings.smtp_pass)
            server.send_message(msg)
        return True
    except Exception as exc:  # pragma: no cover - network dependent
        logger.exception("Failed to send security alert email: %s", exc)
        return False

