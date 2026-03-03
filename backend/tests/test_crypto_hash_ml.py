from backend.app.core.hash_chain import GENESIS_HASH, compute_hash, verify_log_chain
from encryption.crypto_utils import (
    aes256_decrypt,
    aes256_encrypt,
    derive_password_key,
    generate_aes_key,
    generate_iv,
    generate_salt,
    unwrap_aes_key_with_password,
    wrap_aes_key_with_password,
)
from models.anomaly_model import scorer


def test_aes_roundtrip():
    key = generate_aes_key()
    iv = generate_iv()
    plaintext = b"top-secret-data"
    encrypted = aes256_encrypt(plaintext, key, iv)
    decrypted = aes256_decrypt(encrypted, key, iv)
    assert decrypted == plaintext


def test_password_key_wrap_roundtrip():
    aes_key = generate_aes_key()
    salt = generate_salt()
    password_key = derive_password_key("StrongPass!123", salt)
    wrapped, nonce = wrap_aes_key_with_password(aes_key, password_key)
    recovered = unwrap_aes_key_with_password(wrapped, nonce, password_key)
    assert recovered == aes_key


def test_hash_chain_validation():
    class DummyLog:
        def __init__(self, idx, previous_hash, current_hash):
            self.id = idx
            self.user_id = None
            self.event_type = "login_attempt"
            self.status = "failed"
            self.public_ip = "1.1.1.1"
            self.local_ip = "127.0.0.1"
            self.country = "US"
            self.device_info = "pytest"
            self.details = "{}"
            self.threat_delta = 10
            self.risk_score = 55
            self.timestamp = __import__("datetime").datetime.utcnow()
            self.previous_hash = previous_hash
            self.current_hash = current_hash

    payload1 = {
        "id": 1,
        "user_id": None,
        "event_type": "login_attempt",
        "status": "failed",
        "public_ip": "1.1.1.1",
        "local_ip": "127.0.0.1",
        "country": "US",
        "device_info": "pytest",
        "details": "{}",
        "threat_delta": 10.0,
        "risk_score": 55.0,
        "timestamp": "2024-01-01T00:00:00",
    }
    hash1 = compute_hash(GENESIS_HASH, payload1)

    payload2 = {**payload1, "id": 2}
    hash2 = compute_hash(hash1, payload2)

    log1 = DummyLog(1, GENESIS_HASH, hash1)
    log1.timestamp = __import__("datetime").datetime.fromisoformat("2024-01-01T00:00:00")
    log2 = DummyLog(2, hash1, hash2)
    log2.timestamp = __import__("datetime").datetime.fromisoformat("2024-01-01T00:00:00")

    valid, _ = verify_log_chain([log1, log2])
    assert valid is True


def test_anomaly_score_bounds():
    event = [1, 0, 1, 30, 12, 2]
    historical = [[0, 0, 0, 0, 8, 1] for _ in range(30)]
    risk = scorer.score(event, historical)
    assert 0 <= risk <= 100
