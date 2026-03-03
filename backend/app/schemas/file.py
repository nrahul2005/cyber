from datetime import datetime

from pydantic import BaseModel


class EncryptedFileOut(BaseModel):
    id: int
    original_filename: str
    encrypted_path: str
    mime_type: str
    size_bytes: int
    created_at: datetime

    model_config = {"from_attributes": True}


class DecryptRequest(BaseModel):
    password: str

