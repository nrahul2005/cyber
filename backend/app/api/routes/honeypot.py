from datetime import datetime
from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from backend.app.api.deps import RequestContext, get_admin_user, get_db, get_request_context
from backend.app.core.config import settings
from backend.app.models.honeypot_file import HoneypotFile
from backend.app.models.user import User
from backend.app.services.intrusion_service import log_security_event


router = APIRouter(prefix="/honeypot", tags=["Honeypot"])


@router.get("/create")
def create_honeypot_file(
    admin: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    filename = f"sensitive_financial_report_{uuid4().hex[:8]}.txt"
    honeypot_dir = Path(settings.honeypot_storage)
    honeypot_dir.mkdir(parents=True, exist_ok=True)
    path = honeypot_dir / filename

    fake_data = (
        "CONFIDENTIAL DATA\n"
        f"Generated: {datetime.utcnow().isoformat()}Z\n"
        "Bank Account: 100200300400\n"
        "Private Token: hp_live_trap_credential\n"
    )
    path.write_text(fake_data, encoding="utf-8")

    record = HoneypotFile(filename=filename, path=str(path), created_by=admin.id, is_active=True)
    db.add(record)
    db.commit()
    db.refresh(record)
    return {"id": record.id, "filename": record.filename, "path": record.path}


@router.get("/{file_id}/access")
def access_honeypot(
    file_id: int,
    context: RequestContext = Depends(get_request_context),
    db: Session = Depends(get_db),
):
    record = db.query(HoneypotFile).filter(HoneypotFile.id == file_id, HoneypotFile.is_active.is_(True)).first()
    if not record:
        raise HTTPException(status_code=404, detail="Honeypot file not found")

    record.access_count += 1
    db.commit()

    log_security_event(
        db,
        event_type="honeypot_access",
        status="failed",
        public_ip=context.public_ip,
        local_ip=context.local_ip,
        device_info=context.device_info,
        details={"honeypot_id": record.id, "filename": record.filename},
        base_threat=45,
    )

    content = Path(record.path).read_text(encoding="utf-8")
    return PlainTextResponse(content=content)

