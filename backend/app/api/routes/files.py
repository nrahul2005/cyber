import os
from io import BytesIO

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from backend.app.api.deps import RequestContext, get_current_user, get_db, get_request_context
from backend.app.models.encrypted_file import EncryptedFile
from backend.app.models.user import User
from backend.app.schemas.file import DecryptRequest, EncryptedFileOut
from backend.app.services.file_service import decrypt_file, encrypt_upload
from backend.app.services.intrusion_service import log_security_event


router = APIRouter(prefix="/files", tags=["Encrypted Files"])


def _is_supported_upload(mime_type: str) -> bool:
    allowed_prefixes = (
        "image/",
        "video/",
        "application/pdf",
        "application/msword",
        "application/vnd",
        "text/",
    )
    return any(mime_type.startswith(prefix) for prefix in allowed_prefixes)


@router.post("/upload", response_model=EncryptedFileOut)
def upload_file(
    password: str = Form(..., min_length=8),
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    context: RequestContext = Depends(get_request_context),
    db: Session = Depends(get_db),
):
    mime = file.content_type or "application/octet-stream"
    if not _is_supported_upload(mime):
        raise HTTPException(status_code=400, detail="Unsupported file type")

    encrypted = encrypt_upload(db=db, owner_id=current_user.id, file=file, password=password)
    log_security_event(
        db,
        event_type="file_upload_encrypt",
        status="success",
        public_ip=context.public_ip,
        local_ip=context.local_ip,
        device_info=context.device_info,
        details={"file_id": encrypted.id, "filename": encrypted.original_filename},
        user_id=current_user.id,
    )
    return encrypted


@router.get("", response_model=list[EncryptedFileOut])
def list_files(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return (
        db.query(EncryptedFile)
        .filter(EncryptedFile.owner_id == current_user.id)
        .order_by(EncryptedFile.created_at.desc())
        .all()
    )


@router.post("/{file_id}/decrypt")
def decrypt_uploaded_file(
    file_id: int,
    payload: DecryptRequest,
    current_user: User = Depends(get_current_user),
    context: RequestContext = Depends(get_request_context),
    db: Session = Depends(get_db),
):
    record = (
        db.query(EncryptedFile)
        .filter(EncryptedFile.id == file_id, EncryptedFile.owner_id == current_user.id)
        .first()
    )
    if not record:
        raise HTTPException(status_code=404, detail="Encrypted file not found")

    try:
        decrypted_bytes, filename = decrypt_file(record, payload.password)
        log_security_event(
            db,
            event_type="file_decrypt",
            status="success",
            public_ip=context.public_ip,
            local_ip=context.local_ip,
            device_info=context.device_info,
            details={"file_id": file_id, "filename": filename},
            user_id=current_user.id,
        )
    except ValueError:
        log_security_event(
            db,
            event_type="file_decrypt",
            status="failed",
            public_ip=context.public_ip,
            local_ip=context.local_ip,
            device_info=context.device_info,
            details={"file_id": file_id, "reason": "wrong_password"},
            user_id=current_user.id,
            base_threat=15,
        )
        raise HTTPException(status_code=401, detail="Invalid decryption password")

    return StreamingResponse(
        BytesIO(decrypted_bytes),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.delete("/{file_id}", status_code=204)
def delete_file(
    file_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    record = (
        db.query(EncryptedFile)
        .filter(EncryptedFile.id == file_id, EncryptedFile.owner_id == current_user.id)
        .first()
    )
    if not record:
        raise HTTPException(status_code=404, detail="Encrypted file not found")

    if os.path.exists(record.encrypted_path):
        os.remove(record.encrypted_path)
    db.delete(record)
    db.commit()
    return None
