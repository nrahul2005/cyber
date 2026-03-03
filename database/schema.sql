-- SQLite schema for AI-Powered Secure File Encryption and Intrusion Detection System (SOC-ready revision)

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user',
    is_active BOOLEAN NOT NULL DEFAULT 1,
    failed_login_count INTEGER NOT NULL DEFAULT 0,
    last_failed_login_at DATETIME NULL,
    locked_until DATETIME NULL,
    created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS encrypted_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    original_filename VARCHAR(255) NOT NULL,
    encrypted_path VARCHAR(500) NOT NULL,
    rsa_wrapped_key TEXT NOT NULL,
    password_wrapped_key TEXT NOT NULL,
    password_nonce VARCHAR(255) NOT NULL,
    salt VARCHAR(255) NOT NULL,
    iv VARCHAR(255) NOT NULL,
    mime_type VARCHAR(255) NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at DATETIME NOT NULL,
    FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS access_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NULL,
    event_type VARCHAR(100) NOT NULL,
    status VARCHAR(30) NOT NULL,
    public_ip VARCHAR(100) NOT NULL,
    local_ip VARCHAR(100) NOT NULL,
    country VARCHAR(10) NULL,
    device_info VARCHAR(512) NOT NULL,
    details TEXT NOT NULL,
    threat_delta FLOAT NOT NULL DEFAULT 0,
    risk_score FLOAT NOT NULL DEFAULT 0,
    timestamp DATETIME NOT NULL,
    previous_hash VARCHAR(64) NOT NULL,
    current_hash VARCHAR(64) NOT NULL UNIQUE,
    FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS honeypot_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename VARCHAR(255) NOT NULL UNIQUE,
    path VARCHAR(500) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT 1,
    created_by INTEGER NOT NULL,
    access_count INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    FOREIGN KEY(created_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS threat_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NULL,
    source_ip VARCHAR(100) NOT NULL UNIQUE,
    total_threat_score FLOAT NOT NULL DEFAULT 0,
    last_risk_score FLOAT NOT NULL DEFAULT 0,
    last_event_at DATETIME NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_jti VARCHAR(64) NOT NULL UNIQUE,
    ip VARCHAR(100) NOT NULL,
    device_info VARCHAR(512) NOT NULL,
    expires_at DATETIME NOT NULL,
    revoked_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security_config (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    risk_alert_threshold INTEGER NOT NULL DEFAULT 70,
    lockout_threshold INTEGER NOT NULL DEFAULT 5,
    lockout_minutes INTEGER NOT NULL DEFAULT 30,
    login_rate_limit_per_5m INTEGER NOT NULL DEFAULT 10,
    allowed_countries VARCHAR(255) NOT NULL DEFAULT 'US,CA',
    backup_retention_days INTEGER NOT NULL DEFAULT 14,
    updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title VARCHAR(255) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'open',
    source_ip VARCHAR(100) NULL,
    related_log_id INTEGER NULL,
    summary TEXT NOT NULL,
    assigned_to VARCHAR(100) NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    FOREIGN KEY(related_log_id) REFERENCES access_logs(id)
);

CREATE TABLE IF NOT EXISTS audit_exports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    format VARCHAR(10) NOT NULL,
    from_ts DATETIME NOT NULL,
    to_ts DATETIME NOT NULL,
    file_path VARCHAR(500) NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    created_by INTEGER NOT NULL,
    created_at DATETIME NOT NULL,
    FOREIGN KEY(created_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS backup_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_name VARCHAR(255) NOT NULL UNIQUE,
    db_path VARCHAR(500) NOT NULL,
    archive_path VARCHAR(500) NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    created_by INTEGER NOT NULL,
    restore_tested BOOLEAN NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    FOREIGN KEY(created_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS model_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_type VARCHAR(20) NOT NULL,
    sample_count INTEGER NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'started',
    metrics_json TEXT NOT NULL DEFAULT '{}',
    started_at DATETIME NOT NULL,
    completed_at DATETIME NULL
);

CREATE INDEX IF NOT EXISTS idx_access_logs_event_type ON access_logs(event_type);
CREATE INDEX IF NOT EXISTS idx_access_logs_status ON access_logs(status);
CREATE INDEX IF NOT EXISTS idx_access_logs_public_ip ON access_logs(public_ip);
CREATE INDEX IF NOT EXISTS idx_access_logs_timestamp ON access_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_threat_profiles_source_ip ON threat_profiles(source_ip);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_jti ON refresh_tokens(token_jti);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_model_runs_started ON model_runs(started_at);
