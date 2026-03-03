import os
from pathlib import Path
from typing import Tuple
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from fastapi import UploadFile
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.security import load_public_key_pem
from backend.app.models.encrypted_file import EncryptedFile
from encryption.crypto_utils import (
    aes256_decrypt,
    aes256_encrypt,
    b64decode,
    b64encode,
    derive_password_key,
    generate_aes_key,
    generate_iv,
    generate_salt,
    unwrap_aes_key_with_password,
    wrap_aes_key_with_password,
    wrap_aes_key_with_rsa,
)


def _safe_filename(filename: str) -> str:
    return "".join(ch for ch in filename if ch.isalnum() or ch in ("-", "_", ".", " ")).strip() or "file.bin"


def encrypt_upload(db: Session, owner_id: int, file: UploadFile, password: str) -> EncryptedFile:
    safe_name = _safe_filename(file.filename or "upload.bin")
    uid = uuid4().hex

    original_dir = Path(settings.original_storage)
    encrypted_dir = Path(settings.encrypted_storage)
    original_dir.mkdir(parents=True, exist_ok=True)
    encrypted_dir.mkdir(parents=True, exist_ok=True)

    temp_original_path = original_dir / f"{uid}_{safe_name}"
    encrypted_path = encrypted_dir / f"{uid}_{safe_name}.enc"

    raw_data = file.file.read()
    temp_original_path.write_bytes(raw_data)

    # Encrypt payload with a one-time AES-256 key.
    aes_key = generate_aes_key()
    iv = generate_iv()
    encrypted_data = aes256_encrypt(raw_data, aes_key, iv)
    encrypted_path.write_bytes(encrypted_data)

    # Password-derived key is used to gate decryption attempts by end-users.
    salt = generate_salt()
    password_key = derive_password_key(password=password, salt=salt)
    password_wrapped_key, password_nonce = wrap_aes_key_with_password(aes_key, password_key)

    # RSA wrapping keeps key exchange material available for secure sharing workflows.
    public_key_pem = load_public_key_pem()
    rsa_wrapped_key = wrap_aes_key_with_rsa(aes_key, public_key_pem)

    # Ensure plaintext file does not remain on disk after encryption.
    if temp_original_path.exists():
        os.remove(temp_original_path)

    encrypted_file = EncryptedFile(
        owner_id=owner_id,
        original_filename=safe_name,
        encrypted_path=str(encrypted_path),
        rsa_wrapped_key=b64encode(rsa_wrapped_key),
        password_wrapped_key=b64encode(password_wrapped_key),
        password_nonce=b64encode(password_nonce),
        salt=b64encode(salt),
        iv=b64encode(iv),
        mime_type=file.content_type or "application/octet-stream",
        size_bytes=len(raw_data),
    )
    db.add(encrypted_file)
    db.commit()
    db.refresh(encrypted_file)
    return encrypted_file


def decrypt_file(file_record: EncryptedFile, password: str) -> Tuple[bytes, str]:
    encrypted_bytes = Path(file_record.encrypted_path).read_bytes()

    salt = b64decode(file_record.salt)
    password_key = derive_password_key(password=password, salt=salt)
    # Wrong password fails while unwrapping the AES key.
    try:
        aes_key = unwrap_aes_key_with_password(
            wrapped_key=b64decode(file_record.password_wrapped_key),
            nonce=b64decode(file_record.password_nonce),
            password_key=password_key,
        )
    except InvalidTag as exc:
        raise ValueError("Invalid decryption password") from exc

    iv = b64decode(file_record.iv)
    decrypted = aes256_decrypt(encrypted_bytes, aes_key, iv)
    return decrypted, file_record.original_filename
