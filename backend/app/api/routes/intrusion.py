from fastapi import APIRouter, Depends, Query
from sqlalchemy import distinct
from sqlalchemy.orm import Session

from backend.app.api.deps import get_admin_user, get_db
from backend.app.models.access_log import AccessLog
from backend.app.models.user import User
from backend.app.schemas.intrusion import AccessLogOut, DistinctIpOut


router = APIRouter(prefix="/intrusion", tags=["Intrusion Detection"])


@router.get("/logs", response_model=list[AccessLogOut])
def get_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    offset = (page - 1) * page_size
    return db.query(AccessLog).order_by(AccessLog.timestamp.desc()).offset(offset).limit(page_size).all()


@router.get("/ip-list", response_model=list[DistinctIpOut])
def get_ip_list(
    _: User = Depends(get_admin_user),
    db: Session = Depends(get_db),
):
    rows = db.query(distinct(AccessLog.public_ip)).all()
    return [{"ip_address": row[0]} for row in rows if row[0]]

